// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! `F-04` hardened git plumbing for isolated shadow worktrees, and the [`TreeSanitizer`].
//!
//! Threat: an agent-authored tree, or a repository the user merely opened, tries to run code
//! or redirect trust on the user's machine through git itself (hooks, fsmonitor, external
//! diff and textconv drivers, `file://` submodule transport, symlinks that escape the
//! worktree) or through files that tools execute implicitly (`.git*`, `.cargo/config*`,
//! `.vscode/`, `.env*`, `.chinwag/allowed_signers`).
//!
//! [`HardenedGit`] only builds invocations for a closed set of operations with validated
//! revisions and branch names, so no caller-supplied string can become a git option.
//! [`TreeSanitizer`] decides, from modes and paths alone, whether a tree may be materialised.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;
use thiserror::Error;

/// Configuration pinned on every invocation with `-c`, ahead of the subcommand.
pub const HARDENED_CONFIG: [&str; 4] = [
    "core.hooksPath=/dev/null",
    "protocol.file.allow=never",
    "core.fsmonitor=false",
    "core.symlinks=false",
];

/// Subcommands that produce diffs. `--no-ext-diff` and `--no-textconv` are options of these
/// subcommands, not of `git` itself, so they are placed directly after the subcommand.
const DIFF_FAMILY: [&str; 3] = ["diff", "show", "log"];

/// Inherited variables that can redirect git to another repository, config, or helper program.
const SCRUBBED_ENV: [&str; 22] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_SYSTEM",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_EXTERNAL_DIFF",
    "GIT_DIFF_OPTS",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "GIT_PROXY_COMMAND",
];

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum GitArgError {
    #[error("revision is empty, too long, starts with `-`, or contains unsupported characters")]
    InvalidRevision,
    #[error("branch name is not a safe ref name")]
    InvalidRefName,
    #[error("path must be absolute and free of `..` components")]
    InvalidPath,
    #[error("identity fields must be non-empty single-line text without angle brackets")]
    InvalidIdentity,
    #[error("commit message must be non-empty and free of NUL bytes")]
    InvalidMessage,
}

/// A single commit-ish. Ranges and option-like strings are not representable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revision(String);

impl Revision {
    pub fn parse(value: &str) -> Result<Self, GitArgError> {
        let allowed = |c: char| c.is_ascii_alphanumeric() || "._/@^~{}-".contains(c);
        if value.is_empty()
            || value.len() > 256
            || value.starts_with('-')
            || value.contains("..")
            || !value.chars().all(allowed)
        {
            return Err(GitArgError::InvalidRevision);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A branch name accepted by `git check-ref-format --branch`, restricted to a portable alphabet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefName(String);

impl RefName {
    pub fn parse(value: &str) -> Result<Self, GitArgError> {
        let allowed = |c: char| c.is_ascii_alphanumeric() || "._/-".contains(c);
        let component_ok = |part: &str| {
            !part.is_empty()
                && !part.starts_with('.')
                && !part.ends_with(".lock")
                && !part.ends_with('.')
        };
        if value.is_empty()
            || value.len() > 200
            || value.starts_with('-')
            || value.contains("..")
            || value == "HEAD"
            || !value.chars().all(allowed)
            || !value.split('/').all(component_ok)
        {
            return Err(GitArgError::InvalidRefName);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Identity {
    name: String,
    email: String,
}

/// A fully built git invocation. Inspect it with [`GitInvocation::argv`] or run it with
/// [`GitInvocation::to_command`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitInvocation {
    program: PathBuf,
    cwd: PathBuf,
    args: Vec<OsString>,
    identity: Option<Identity>,
}

impl GitInvocation {
    /// Arguments after the program name.
    pub fn argv(&self) -> &[OsString] {
        &self.args
    }

    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    /// Builds the process. User-global and system git config are not read: a shadow worktree
    /// runs with the repository's own config plus [`HARDENED_CONFIG`], nothing else.
    pub fn to_command(&self) -> Command {
        let mut command = Command::new(&self.program);
        command.current_dir(&self.cwd).args(&self.args);
        for name in SCRUBBED_ENV {
            command.env_remove(name);
        }
        command
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0");
        if let Some(identity) = &self.identity {
            command
                .env("GIT_AUTHOR_NAME", &identity.name)
                .env("GIT_AUTHOR_EMAIL", &identity.email)
                .env("GIT_COMMITTER_NAME", &identity.name)
                .env("GIT_COMMITTER_EMAIL", &identity.email);
        }
        command
    }
}

/// Builder for hardened git invocations rooted at one repository or worktree directory.
#[derive(Clone, Debug)]
pub struct HardenedGit {
    program: PathBuf,
    dir: PathBuf,
    identity: Option<Identity>,
}

impl HardenedGit {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            program: PathBuf::from("git"),
            dir: dir.into(),
            identity: None,
        }
    }

    /// Uses a specific git executable instead of the first `git` on `PATH`.
    pub fn with_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = program.into();
        self
    }

    /// Author and committer for commits made in the shadow worktree. Required for
    /// [`HardenedGit::commit`] because user-global config is not read.
    pub fn with_identity(mut self, name: &str, email: &str) -> Result<Self, GitArgError> {
        let ok = |field: &str| {
            !field.trim().is_empty()
                && field.len() <= 200
                && !field
                    .chars()
                    .any(|c| c.is_control() || c == '<' || c == '>')
        };
        if !ok(name) || !ok(email) {
            return Err(GitArgError::InvalidIdentity);
        }
        self.identity = Some(Identity {
            name: name.to_owned(),
            email: email.to_owned(),
        });
        Ok(self)
    }

    fn invocation(&self, subcommand: &'static str, tail: Vec<OsString>) -> GitInvocation {
        let mut args: Vec<OsString> = vec!["--no-pager".into()];
        for setting in HARDENED_CONFIG {
            args.push("-c".into());
            args.push(setting.into());
        }
        args.push(subcommand.into());
        if DIFF_FAMILY.contains(&subcommand) {
            args.push("--no-ext-diff".into());
            args.push("--no-textconv".into());
        }
        args.extend(tail);
        GitInvocation {
            program: self.program.clone(),
            cwd: self.dir.clone(),
            args,
            identity: self.identity.clone(),
        }
    }

    /// `git worktree add -b <branch> <path> <base>`.
    pub fn worktree_add(
        &self,
        path: &Path,
        branch: &RefName,
        base: &Revision,
    ) -> Result<GitInvocation, GitArgError> {
        let path = absolute_path(path)?;
        Ok(self.invocation(
            "worktree",
            vec![
                "add".into(),
                "-b".into(),
                branch.as_str().into(),
                "--end-of-options".into(),
                path,
                base.as_str().into(),
            ],
        ))
    }

    /// `git worktree remove --force <path>`.
    pub fn worktree_remove(&self, path: &Path) -> Result<GitInvocation, GitArgError> {
        let path = absolute_path(path)?;
        Ok(self.invocation(
            "worktree",
            vec![
                "remove".into(),
                "--force".into(),
                "--end-of-options".into(),
                path,
            ],
        ))
    }

    /// NUL-delimited porcelain listing of all worktrees.
    pub fn worktree_list(&self) -> GitInvocation {
        self.invocation(
            "worktree",
            vec!["list".into(), "--porcelain".into(), "-z".into()],
        )
    }

    /// Recursive NUL-delimited tree listing; feed stdout to [`TreeSanitizer::check_ls_tree`].
    pub fn ls_tree(&self, revision: &Revision) -> GitInvocation {
        self.invocation(
            "ls-tree",
            vec![
                "-r".into(),
                "-z".into(),
                "--full-tree".into(),
                "--end-of-options".into(),
                revision.as_str().into(),
            ],
        )
    }

    /// Diff between two commits with external diff and textconv drivers disabled.
    pub fn diff(&self, base: &Revision, head: &Revision) -> GitInvocation {
        self.invocation(
            "diff",
            vec![
                "--end-of-options".into(),
                base.as_str().into(),
                head.as_str().into(),
                "--".into(),
            ],
        )
    }

    /// Patch for one commit with external diff and textconv drivers disabled.
    pub fn show(&self, revision: &Revision) -> GitInvocation {
        self.invocation(
            "show",
            vec![
                "--end-of-options".into(),
                revision.as_str().into(),
                "--".into(),
            ],
        )
    }

    pub fn status(&self) -> GitInvocation {
        self.invocation(
            "status",
            vec!["--porcelain=v1".into(), "-z".into(), "--no-renames".into()],
        )
    }

    pub fn add_all(&self) -> GitInvocation {
        self.invocation("add", vec!["--all".into(), "--".into(), ".".into()])
    }

    pub fn commit(&self, message: &str) -> Result<GitInvocation, GitArgError> {
        if message.trim().is_empty() || message.contains('\0') {
            return Err(GitArgError::InvalidMessage);
        }
        let mut message_arg = OsString::from("--message=");
        message_arg.push(message);
        Ok(self.invocation("commit", vec!["--no-gpg-sign".into(), message_arg]))
    }

    pub fn rev_parse(&self, revision: &Revision) -> GitInvocation {
        self.invocation(
            "rev-parse",
            vec![
                "--verify".into(),
                "--end-of-options".into(),
                revision.as_str().into(),
            ],
        )
    }
}

fn absolute_path(path: &Path) -> Result<OsString, GitArgError> {
    use std::path::Component;
    let clean = path.components().all(|part| {
        matches!(
            part,
            Component::RootDir | Component::Normal(_) | Component::Prefix(_)
        )
    });
    if !path.is_absolute() || !clean {
        return Err(GitArgError::InvalidPath);
    }
    Ok(path.as_os_str().to_owned())
}

/// Why the [`TreeSanitizer`] refused an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Error)]
#[serde(rename_all = "snake_case")]
pub enum Rejection {
    #[error("symbolic link entries are not allowed")]
    Symlink,
    #[error("nested repository links are not allowed")]
    Gitlink,
    #[error("unrecognised entry mode")]
    UnknownMode,
    #[error("path is empty, absolute, or contains `.`, `..`, backslash, or control characters")]
    UnsafePath,
    #[error("path is not valid UTF-8")]
    NonUtf8Path,
    #[error("repository metadata paths (`.git*`) are protected")]
    GitMetadata,
    #[error("the signer trust list is protected")]
    AllowedSigners,
    #[error("build tool configuration (`.cargo/config*`) is protected")]
    CargoConfig,
    #[error("editor workspace configuration (`.vscode/`) is protected")]
    VscodeDir,
    #[error("environment files (`.env*`) are protected")]
    EnvFile,
    #[error("an existing path component is a symbolic link")]
    SymlinkOnDisk,
    #[error("tree listing is malformed")]
    MalformedListing,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Error)]
#[error("{path}: {rejection}")]
pub struct SanitizeError {
    /// Offending path, lossily decoded for display.
    pub path: String,
    pub rejection: Rejection,
}

/// A tree entry that passed [`TreeSanitizer::check_entry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizedEntry {
    pub path: String,
    pub executable: bool,
}

const MODE_FILE: u32 = 0o100_644;
const MODE_EXECUTABLE: u32 = 0o100_755;
const MODE_TREE: u32 = 0o040_000;
const MODE_SYMLINK: u32 = 0o120_000;
const MODE_GITLINK: u32 = 0o160_000;

/// Code points HFS+ ignores when comparing names; git strips the same set before testing for
/// `.git`, so `.g\u{200c}it` must be treated as `.git`.
fn is_hfs_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}'
    )
}

/// The name a case-insensitive, HFS+ or NTFS filesystem would resolve this component to.
fn fold_component(component: &str) -> String {
    let folded: String = component
        .chars()
        .filter(|c| !is_hfs_ignorable(*c))
        .flat_map(char::to_lowercase)
        .collect();
    folded.trim_end_matches(['.', ' ']).to_owned()
}

/// Stateless policy over tree entries and write targets.
#[derive(Clone, Copy, Debug, Default)]
pub struct TreeSanitizer;

impl TreeSanitizer {
    /// Checks a repository-relative path written with `/` separators.
    pub fn check_path(path: &str) -> Result<(), Rejection> {
        if path.is_empty() || path.starts_with('/') || path.len() > 4096 {
            return Err(Rejection::UnsafePath);
        }
        let mut previous: Option<String> = None;
        for component in path.split('/') {
            if component.is_empty()
                || component == "."
                || component == ".."
                || component.chars().any(|c| c.is_control() || c == '\\')
            {
                return Err(Rejection::UnsafePath);
            }
            let folded = fold_component(component);
            if folded.is_empty() {
                return Err(Rejection::UnsafePath);
            }
            // `git~1` is the NTFS short name of `.git`.
            if folded.starts_with(".git") || folded == "git~1" {
                return Err(Rejection::GitMetadata);
            }
            if folded == ".vscode" {
                return Err(Rejection::VscodeDir);
            }
            if folded.starts_with(".env") {
                return Err(Rejection::EnvFile);
            }
            match previous.as_deref() {
                Some(".chinwag") if folded == "allowed_signers" => {
                    return Err(Rejection::AllowedSigners);
                }
                Some(".cargo") if folded.starts_with("config") => {
                    return Err(Rejection::CargoConfig);
                }
                _ => {}
            }
            previous = Some(folded);
        }
        Ok(())
    }

    /// Checks one tree entry by git mode and path.
    pub fn check_entry(mode: u32, path: &str) -> Result<(), Rejection> {
        match mode {
            MODE_SYMLINK => return Err(Rejection::Symlink),
            MODE_GITLINK => return Err(Rejection::Gitlink),
            MODE_FILE | MODE_EXECUTABLE | MODE_TREE => {}
            _ => return Err(Rejection::UnknownMode),
        }
        Self::check_path(path)
    }

    /// Checks the stdout of [`HardenedGit::ls_tree`] (`<mode> <type> <object>\t<path>\0` records).
    /// Fails on the first refused entry; an accepted tree returns its blob entries in order.
    pub fn check_ls_tree(listing: &[u8]) -> Result<Vec<SanitizedEntry>, SanitizeError> {
        let mut entries = Vec::new();
        for record in listing.split(|byte| *byte == 0) {
            if record.is_empty() {
                continue;
            }
            let display = || String::from_utf8_lossy(record).into_owned();
            let malformed = || SanitizeError {
                path: display(),
                rejection: Rejection::MalformedListing,
            };
            let tab = record
                .iter()
                .position(|b| *b == b'\t')
                .ok_or_else(malformed)?;
            let (meta, raw_path) = (&record[..tab], &record[tab + 1..]);
            let reject = |rejection| SanitizeError {
                path: String::from_utf8_lossy(raw_path).into_owned(),
                rejection,
            };
            let meta = std::str::from_utf8(meta).map_err(|_| malformed())?;
            let mut fields = meta.split(' ');
            let (Some(mode), Some(_kind), Some(_object), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(malformed());
            };
            if mode.len() != 6 {
                return Err(malformed());
            }
            let mode = u32::from_str_radix(mode, 8).map_err(|_| malformed())?;
            let path = std::str::from_utf8(raw_path).map_err(|_| reject(Rejection::NonUtf8Path))?;
            Self::check_entry(mode, path).map_err(reject)?;
            if mode != MODE_TREE {
                entries.push(SanitizedEntry {
                    path: path.to_owned(),
                    executable: mode == MODE_EXECUTABLE,
                });
            }
        }
        Ok(entries)
    }

    /// Checks a write of `relative` beneath `root`: the path must pass [`Self::check_path`] and
    /// no component that already exists on disk may be a symbolic link, so the write cannot
    /// land outside `root`.
    pub fn check_write(root: &Path, relative: &str) -> Result<PathBuf, Rejection> {
        Self::check_path(relative)?;
        let mut current = root.to_path_buf();
        for component in relative.split('/') {
            current.push(component);
            match std::fs::symlink_metadata(&current) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(Rejection::SymlinkOnDisk);
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        Ok(root.join(relative))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn strings(invocation: &GitInvocation) -> Vec<String> {
        invocation
            .argv()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    const PREFIX: [&str; 9] = [
        "--no-pager",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "protocol.file.allow=never",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.symlinks=false",
    ];

    fn rev(value: &str) -> Revision {
        Revision::parse(value).unwrap()
    }

    #[test]
    fn every_invocation_starts_with_the_hardened_prefix() {
        let git = HardenedGit::new("/repo");
        let branch = RefName::parse("dave/shadow-1").unwrap();
        let invocations = [
            git.worktree_add(Path::new("/tmp/shadow"), &branch, &rev("main"))
                .unwrap(),
            git.worktree_remove(Path::new("/tmp/shadow")).unwrap(),
            git.worktree_list(),
            git.ls_tree(&rev("HEAD")),
            git.diff(&rev("main"), &rev("HEAD")),
            git.show(&rev("HEAD")),
            git.status(),
            git.add_all(),
            git.commit("message").unwrap(),
            git.rev_parse(&rev("HEAD")),
        ];
        for invocation in &invocations {
            let argv = strings(invocation);
            assert_eq!(&argv[..9], PREFIX, "{argv:?}");
            assert_eq!(invocation.cwd(), Path::new("/repo"));
        }
    }

    #[test]
    fn diff_family_disables_external_drivers_after_the_subcommand() {
        let git = HardenedGit::new("/repo");
        assert_eq!(
            strings(&git.diff(&rev("main"), &rev("HEAD")))[9..],
            [
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--end-of-options",
                "main",
                "HEAD",
                "--"
            ]
        );
        assert_eq!(
            strings(&git.show(&rev("HEAD")))[9..12],
            ["show", "--no-ext-diff", "--no-textconv"]
        );
        assert!(!strings(&git.status()).contains(&"--no-ext-diff".to_owned()));
    }

    #[test]
    fn worktree_add_argv_is_exact() {
        let git = HardenedGit::new("/repo");
        let branch = RefName::parse("dave/change-1").unwrap();
        let argv = strings(
            &git.worktree_add(Path::new("/tmp/shadow"), &branch, &rev("abc123"))
                .unwrap(),
        );
        assert_eq!(
            argv[9..],
            [
                "worktree",
                "add",
                "-b",
                "dave/change-1",
                "--end-of-options",
                "/tmp/shadow",
                "abc123"
            ]
        );
    }

    #[test]
    fn option_like_and_range_revisions_are_refused() {
        for bad in [
            "",
            "-c",
            "--upload-pack=touch /tmp/x",
            "main..HEAD",
            "a b",
            "a\nb",
            "a:b",
            "$(id)",
            "a;b",
            &"x".repeat(257),
        ] {
            assert_eq!(
                Revision::parse(bad),
                Err(GitArgError::InvalidRevision),
                "{bad:?}"
            );
        }
        for good in [
            "HEAD",
            "main",
            "HEAD~2",
            "v1.0^{commit}",
            "feat/x-1",
            "abc123",
            "@{u}",
        ] {
            assert!(Revision::parse(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn unsafe_branch_names_are_refused() {
        for bad in [
            "", "-b", "HEAD", "a..b", "a b", "a//b", "/a", "a/", ".hidden", "a/.b", "a.lock", "a.",
            "a~1", "a^", "a:b", "a\\b", "a@{1}",
        ] {
            assert_eq!(
                RefName::parse(bad),
                Err(GitArgError::InvalidRefName),
                "{bad:?}"
            );
        }
        for good in ["main", "dave/change-1", "feat/chwg-0285_x.y"] {
            assert!(RefName::parse(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn worktree_paths_must_be_absolute_and_normalised() {
        let git = HardenedGit::new("/repo");
        let branch = RefName::parse("b").unwrap();
        for bad in ["relative/path", "-x", "/tmp/../etc", "../up"] {
            assert_eq!(
                git.worktree_add(Path::new(bad), &branch, &rev("HEAD"))
                    .unwrap_err(),
                GitArgError::InvalidPath,
                "{bad}"
            );
            assert_eq!(
                git.worktree_remove(Path::new(bad)).unwrap_err(),
                GitArgError::InvalidPath
            );
        }
    }

    #[test]
    fn identity_and_message_are_validated() {
        let git = HardenedGit::new("/repo");
        assert_eq!(git.commit("  ").unwrap_err(), GitArgError::InvalidMessage);
        assert_eq!(git.commit("a\0b").unwrap_err(), GitArgError::InvalidMessage);
        assert_eq!(
            strings(&git.commit("-m looks like a flag").unwrap())[9..],
            ["commit", "--no-gpg-sign", "--message=-m looks like a flag"]
        );
        for (name, email) in [("", "a@b"), ("A <x>", "a@b"), ("A", "a\n@b"), ("A", "")] {
            assert_eq!(
                HardenedGit::new("/repo")
                    .with_identity(name, email)
                    .unwrap_err(),
                GitArgError::InvalidIdentity
            );
        }
    }

    #[test]
    fn command_environment_is_scrubbed_and_pinned() {
        let git = HardenedGit::new("/repo")
            .with_identity("Dave", "dave@example.invalid")
            .unwrap();
        let command = git.status().to_command();
        let envs: Vec<(String, Option<String>)> = command
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        let value = |name: &str| envs.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
        for removed in [
            "GIT_DIR",
            "GIT_EXTERNAL_DIFF",
            "GIT_SSH_COMMAND",
            "GIT_CONFIG_PARAMETERS",
        ] {
            assert_eq!(value(removed), Some(None), "{removed} must be removed");
        }
        assert_eq!(
            value("GIT_CONFIG_GLOBAL"),
            Some(Some("/dev/null".to_owned()))
        );
        assert_eq!(value("GIT_CONFIG_NOSYSTEM"), Some(Some("1".to_owned())));
        assert_eq!(value("GIT_TERMINAL_PROMPT"), Some(Some("0".to_owned())));
        assert_eq!(value("GIT_AUTHOR_NAME"), Some(Some("Dave".to_owned())));
        assert_eq!(
            value("GIT_COMMITTER_EMAIL"),
            Some(Some("dave@example.invalid".to_owned()))
        );
    }

    fn run(invocation: &GitInvocation) -> std::process::Output {
        invocation
            .to_command()
            .output()
            .expect("git must be installed to run this test")
    }

    fn init_repo(dir: &Path) -> HardenedGit {
        let init = Command::new("git")
            .args(["init", "--quiet", "--initial-branch=main"])
            .arg(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("git must be installed to run this test");
        assert!(
            init.status.success(),
            "{}",
            String::from_utf8_lossy(&init.stderr)
        );
        HardenedGit::new(dir)
            .with_identity("Test", "test@example.invalid")
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn real_git_accepts_every_invocation_and_never_runs_hooks() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let git = init_repo(&repo);

        let marker = temp.path().join("hook-ran");
        let hooks = repo.join(".git/hooks");
        fs::create_dir_all(&hooks).unwrap();
        for hook in ["pre-commit", "post-commit", "post-checkout"] {
            let path = hooks.join(hook);
            fs::write(&path, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        fs::write(repo.join("a.txt"), "one\n").unwrap();
        for invocation in [git.add_all(), git.commit("first").unwrap()] {
            let output = run(&invocation);
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        fs::write(repo.join("a.txt"), "two\n").unwrap();
        for invocation in [git.add_all(), git.commit("second").unwrap()] {
            assert!(run(&invocation).status.success());
        }

        let shadow = temp.path().join("shadow");
        let branch = RefName::parse("dave/shadow").unwrap();
        let add = run(&git.worktree_add(&shadow, &branch, &rev("HEAD")).unwrap());
        assert!(
            add.status.success(),
            "{}",
            String::from_utf8_lossy(&add.stderr)
        );
        assert_eq!(fs::read_to_string(shadow.join("a.txt")).unwrap(), "two\n");

        let diff = run(&git.diff(&rev("HEAD~1"), &rev("HEAD")));
        assert!(
            diff.status.success(),
            "{}",
            String::from_utf8_lossy(&diff.stderr)
        );
        assert!(String::from_utf8_lossy(&diff.stdout).contains("+two"));

        let show = run(&git.show(&rev("HEAD")));
        assert!(
            show.status.success(),
            "{}",
            String::from_utf8_lossy(&show.stderr)
        );

        for invocation in [
            git.status(),
            git.worktree_list(),
            git.rev_parse(&rev("HEAD")),
        ] {
            let output = run(&invocation);
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let listing = run(&git.ls_tree(&rev("HEAD")));
        assert!(listing.status.success());
        assert_eq!(
            TreeSanitizer::check_ls_tree(&listing.stdout).unwrap(),
            [SanitizedEntry {
                path: "a.txt".to_owned(),
                executable: false
            }]
        );

        let remove = run(&git.worktree_remove(&shadow).unwrap());
        assert!(
            remove.status.success(),
            "{}",
            String::from_utf8_lossy(&remove.stderr)
        );
        assert!(!shadow.exists());
        assert!(
            !marker.exists(),
            "a repository hook ran despite core.hooksPath=/dev/null"
        );
    }

    #[cfg(unix)]
    #[test]
    fn real_git_tree_with_symlink_and_protected_files_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let git = init_repo(&repo);

        fs::write(repo.join("ok.txt"), "fine\n").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", repo.join("link")).unwrap();
        // The hardened config stores symlinks as plain files, so stage this one with stock
        // settings to model a tree authored elsewhere.
        let staged = Command::new("git")
            .current_dir(&repo)
            .args(["-c", "core.symlinks=true", "add", "--all"])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        assert!(staged.status.success());
        assert!(run(&git.commit("with symlink").unwrap()).status.success());

        let listing = run(&git.ls_tree(&rev("HEAD")));
        let error = TreeSanitizer::check_ls_tree(&listing.stdout).unwrap_err();
        assert_eq!(
            error,
            SanitizeError {
                path: "link".to_owned(),
                rejection: Rejection::Symlink
            }
        );
    }

    #[test]
    fn protected_paths_are_refused_at_any_depth_and_in_any_case() {
        let cases = [
            (".git", Rejection::GitMetadata),
            (".git/config", Rejection::GitMetadata),
            (".git/hooks/pre-commit", Rejection::GitMetadata),
            (".gitmodules", Rejection::GitMetadata),
            (".gitattributes", Rejection::GitMetadata),
            (".gitignore", Rejection::GitMetadata),
            (".github/workflows/ci.yml", Rejection::GitMetadata),
            ("sub/.git/config", Rejection::GitMetadata),
            (".GIT/config", Rejection::GitMetadata),
            (".Git", Rejection::GitMetadata),
            (".git./config", Rejection::GitMetadata),
            (".git /config", Rejection::GitMetadata),
            (".g\u{200c}it/config", Rejection::GitMetadata),
            ("GIT~1/config", Rejection::GitMetadata),
            (".git::$INDEX_ALLOCATION/config", Rejection::GitMetadata),
            (".chinwag/allowed_signers", Rejection::AllowedSigners),
            (".CHINWAG/Allowed_Signers", Rejection::AllowedSigners),
            ("nested/.chinwag/allowed_signers", Rejection::AllowedSigners),
            (".cargo/config", Rejection::CargoConfig),
            (".cargo/config.toml", Rejection::CargoConfig),
            ("crates/x/.cargo/config.toml", Rejection::CargoConfig),
            (".Cargo/CONFIG.TOML", Rejection::CargoConfig),
            (".vscode", Rejection::VscodeDir),
            (".vscode/tasks.json", Rejection::VscodeDir),
            ("pkg/.vscode/settings.json", Rejection::VscodeDir),
            (".VSCode/settings.json", Rejection::VscodeDir),
            (".env", Rejection::EnvFile),
            (".env.local", Rejection::EnvFile),
            (".envrc", Rejection::EnvFile),
            ("app/.env.production", Rejection::EnvFile),
            (".ENV", Rejection::EnvFile),
            (".env/secrets", Rejection::EnvFile),
        ];
        for (path, expected) in cases {
            assert_eq!(TreeSanitizer::check_path(path), Err(expected), "{path:?}");
            assert_eq!(
                TreeSanitizer::check_entry(MODE_FILE, path),
                Err(expected),
                "{path:?}"
            );
        }
    }

    #[test]
    fn unsafe_path_shapes_are_refused() {
        for path in [
            "",
            "/etc/passwd",
            "a/../b",
            "..",
            "./a",
            "a//b",
            "a/",
            "a\\b",
            "a\nb",
            "a\0b",
            "...",
            " ",
        ] {
            assert_eq!(
                TreeSanitizer::check_path(path),
                Err(Rejection::UnsafePath),
                "{path:?}"
            );
        }
    }

    #[test]
    fn ordinary_paths_and_lookalikes_are_accepted() {
        for path in [
            "src/lib.rs",
            "openspec/changes/add-login/proposal.md",
            ".chinwag/board.toml",
            ".cargo/audit.toml",
            "cargo/config.toml",
            "config.toml",
            "docs/git-guide.md",
            "env/settings.py",
            "environment.yml",
            "my.env",
            "vscode/readme.md",
            "allowed_signers",
            "naïve/ünïcode.md",
        ] {
            assert_eq!(TreeSanitizer::check_path(path), Ok(()), "{path}");
        }
    }

    #[test]
    fn entry_modes_are_closed_over_regular_files_and_trees() {
        assert_eq!(TreeSanitizer::check_entry(0o100_644, "a"), Ok(()));
        assert_eq!(TreeSanitizer::check_entry(0o100_755, "a"), Ok(()));
        assert_eq!(TreeSanitizer::check_entry(0o040_000, "a"), Ok(()));
        assert_eq!(
            TreeSanitizer::check_entry(0o120_000, "a"),
            Err(Rejection::Symlink)
        );
        assert_eq!(
            TreeSanitizer::check_entry(0o160_000, "a"),
            Err(Rejection::Gitlink)
        );
        assert_eq!(
            TreeSanitizer::check_entry(0o100_664, "a"),
            Err(Rejection::UnknownMode)
        );
        assert_eq!(
            TreeSanitizer::check_entry(0, "a"),
            Err(Rejection::UnknownMode)
        );
        // Mode is judged before the path, so a symlink named like a normal file is still refused.
        assert_eq!(
            TreeSanitizer::check_entry(0o120_000, ".git"),
            Err(Rejection::Symlink)
        );
    }

    fn record(mode: &str, kind: &str, path: &[u8]) -> Vec<u8> {
        let mut out =
            format!("{mode} {kind} 0123456789abcdef0123456789abcdef01234567\t").into_bytes();
        out.extend_from_slice(path);
        out.push(0);
        out
    }

    #[test]
    fn ls_tree_listing_is_parsed_strictly() {
        let mut listing = record("100644", "blob", b"src/lib.rs");
        listing.extend(record("100755", "blob", b"scripts/run with space.sh"));
        listing.extend(record("040000", "tree", b"src"));
        assert_eq!(
            TreeSanitizer::check_ls_tree(&listing).unwrap(),
            [
                SanitizedEntry {
                    path: "src/lib.rs".to_owned(),
                    executable: false
                },
                SanitizedEntry {
                    path: "scripts/run with space.sh".to_owned(),
                    executable: true
                },
            ]
        );
        assert_eq!(TreeSanitizer::check_ls_tree(b"").unwrap(), []);

        let rejection =
            |listing: &[u8]| TreeSanitizer::check_ls_tree(listing).unwrap_err().rejection;
        assert_eq!(
            rejection(&record("160000", "commit", b"vendor/sub")),
            Rejection::Gitlink
        );
        assert_eq!(
            rejection(&record("120000", "blob", b"link")),
            Rejection::Symlink
        );
        assert_eq!(
            rejection(&record("100644", "blob", b".gitmodules")),
            Rejection::GitMetadata
        );
        assert_eq!(
            rejection(&record("100644", "blob", b"bad\xff")),
            Rejection::NonUtf8Path
        );
        assert_eq!(
            rejection(&record("100644", "blob", b"line\nbreak")),
            Rejection::UnsafePath
        );
        assert_eq!(
            rejection(b"100644 blob abc no-tab\0"),
            Rejection::MalformedListing
        );
        assert_eq!(
            rejection(b"100644 blob\tpath\0"),
            Rejection::MalformedListing
        );
        assert_eq!(
            rejection(b"1006x4 blob abc\tpath\0"),
            Rejection::MalformedListing
        );
        assert_eq!(
            rejection(b"644 blob abc\tpath\0"),
            Rejection::MalformedListing
        );
        assert_eq!(
            rejection(b"100644 blob abc extra\tpath\0"),
            Rejection::MalformedListing
        );

        let mut mixed = record("100644", "blob", b"ok.txt");
        mixed.extend(record("100644", "blob", b".env"));
        assert_eq!(
            TreeSanitizer::check_ls_tree(&mixed).unwrap_err(),
            SanitizeError {
                path: ".env".to_owned(),
                rejection: Rejection::EnvFile
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn writes_through_symlinked_components_are_refused() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let outside = temp.path().join("outside");
        fs::create_dir_all(root.join("real")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();
        std::os::unix::fs::symlink(outside.join("target.txt"), root.join("real/leaf.txt")).unwrap();

        assert_eq!(
            TreeSanitizer::check_write(&root, "escape/file.txt"),
            Err(Rejection::SymlinkOnDisk)
        );
        assert_eq!(
            TreeSanitizer::check_write(&root, "real/leaf.txt"),
            Err(Rejection::SymlinkOnDisk)
        );
        assert_eq!(
            TreeSanitizer::check_write(&root, "real/new/deep.txt"),
            Ok(root.join("real/new/deep.txt"))
        );
        assert_eq!(
            TreeSanitizer::check_write(&root, ".env"),
            Err(Rejection::EnvFile)
        );
        assert_eq!(
            TreeSanitizer::check_write(&root, "../outside/x"),
            Err(Rejection::UnsafePath)
        );
    }
}
