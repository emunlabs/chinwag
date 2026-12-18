// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Filesystem access for repositories that are not trusted. Nothing here follows a symbolic
//! link below the repository root: links are skipped when listing and refused when named, so
//! a planted link cannot make a read disclose, or a write land on, a file outside the root.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::error::SpecError;

pub(crate) const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_DEPTH: usize = 12;
const MAX_ENTRIES: usize = 20_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Dir,
}

fn io(path: &Path, source: std::io::Error) -> SpecError {
    SpecError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Fails if any existing component of `target` below `root` is a symbolic link.
pub(crate) fn ensure_plain(root: &Path, target: &Path) -> Result<(), SpecError> {
    let Ok(relative) = target.strip_prefix(root) else {
        return Err(SpecError::SymlinkRefused(target.to_path_buf()));
    };
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(SpecError::SymlinkRefused(current));
            }
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(io(&current, error)),
        }
    }
    Ok(())
}

/// What `path` is, without following links. `None` when it does not exist.
pub(crate) fn kind(root: &Path, path: &Path) -> Result<Option<Kind>, SpecError> {
    ensure_plain(root, path)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(Kind::Dir)),
        Ok(metadata) if metadata.is_file() => Ok(Some(Kind::File)),
        Ok(_) => Err(SpecError::Unreadable(path.to_path_buf())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io(path, error)),
    }
}

/// Reads a regular UTF-8 file of bounded size. `None` when it does not exist.
pub(crate) fn read_text(root: &Path, path: &Path) -> Result<Option<String>, SpecError> {
    ensure_plain(root, path)?;
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io(path, error)),
    };
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
        return Err(SpecError::Unreadable(path.to_path_buf()));
    }
    let bytes = fs::read(path).map_err(|error| io(path, error))?;
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| SpecError::Unreadable(path.to_path_buf()))
}

/// Names and kinds of the entries in `dir`, sorted by name. Symbolic links, special files,
/// and names that are not UTF-8 are left out. A missing directory is empty.
pub(crate) fn entries(root: &Path, dir: &Path) -> Result<Vec<(String, Kind)>, SpecError> {
    ensure_plain(root, dir)?;
    let reader = match fs::read_dir(dir) {
        Ok(reader) => reader,
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(io(dir, error)),
    };
    let mut out = Vec::new();
    for entry in reader.take(MAX_ENTRIES) {
        let entry = entry.map_err(|error| io(dir, error))?;
        let file_type = entry.file_type().map_err(|error| io(dir, error))?;
        let kind = if file_type.is_dir() {
            Kind::Dir
        } else if file_type.is_file() {
            Kind::File
        } else {
            continue;
        };
        if let Ok(name) = entry.file_name().into_string() {
            out.push((name, kind));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Relative `/`-separated paths of every regular file beneath `dir`, sorted.
pub(crate) fn walk(root: &Path, dir: &Path) -> Result<Vec<String>, SpecError> {
    fn visit(
        root: &Path,
        dir: &Path,
        prefix: &str,
        depth: usize,
        out: &mut Vec<String>,
    ) -> Result<(), SpecError> {
        if depth > MAX_DEPTH || out.len() >= MAX_ENTRIES {
            return Ok(());
        }
        for (name, kind) in entries(root, dir)? {
            let relative = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            match kind {
                Kind::File => out.push(relative),
                Kind::Dir => visit(root, &dir.join(&name), &relative, depth + 1, out)?,
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    visit(root, dir, "", 0, &mut out)?;
    out.sort();
    Ok(out)
}

pub(crate) fn create_dir_all(root: &Path, dir: &Path) -> Result<(), SpecError> {
    ensure_plain(root, dir)?;
    fs::create_dir_all(dir).map_err(|error| io(dir, error))?;
    ensure_plain(root, dir)
}

fn temp_sibling(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    path.with_file_name(format!(".{name}.chinwag-tmp"))
}

/// Writes `content` to a sibling temporary file. [`commit`] moves it into place.
pub(crate) fn stage(root: &Path, path: &Path, content: &str) -> Result<(), SpecError> {
    if let Some(parent) = path.parent() {
        create_dir_all(root, parent)?;
    }
    ensure_plain(root, path)?;
    let temp = temp_sibling(path);
    ensure_plain(root, &temp)?;
    fs::write(&temp, content).map_err(|error| io(&temp, error))
}

/// Renames a staged file over its destination.
pub(crate) fn commit(root: &Path, path: &Path) -> Result<(), SpecError> {
    ensure_plain(root, path)?;
    let temp = temp_sibling(path);
    fs::rename(&temp, path).map_err(|error| io(path, error))
}

/// Removes a staged file that will not be committed.
pub(crate) fn discard(path: &Path) {
    let _ = fs::remove_file(temp_sibling(path));
}

pub(crate) fn write_atomic(root: &Path, path: &Path, content: &str) -> Result<(), SpecError> {
    stage(root, path, content)?;
    commit(root, path).inspect_err(|_| discard(path))
}

pub(crate) fn rename(root: &Path, from: &Path, to: &Path) -> Result<(), SpecError> {
    ensure_plain(root, from)?;
    ensure_plain(root, to)?;
    fs::rename(from, to).map_err(|error| io(to, error))
}

/// A single path segment that is safe to join onto a directory: no separators, no leading
/// dot, no control characters, and nothing a shell or Windows would treat specially.
pub(crate) fn is_safe_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= 120
        && !segment.starts_with('.')
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Lower-case words joined by single hyphens.
pub(crate) fn is_kebab(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name.split('-').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

/// Turns free text into a kebab-case name, or `None` if nothing usable remains.
pub(crate) fn slugify(text: &str) -> Option<String> {
    let words: Vec<String> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let mut slug = words.join("-");
    slug.truncate(80);
    let slug = slug.trim_end_matches('-').to_owned();
    is_kebab(&slug).then_some(slug)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_and_slug_rules() {
        for good in ["auth", "user-auth", "v2.1", "A_b", "2026-11-14-add-login"] {
            assert!(is_safe_segment(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "a/b",
            "a\\b",
            "a b",
            "a\0",
            "é",
            &"x".repeat(121),
        ] {
            assert!(!is_safe_segment(bad), "{bad:?}");
        }
        for good in ["add-login", "a", "v2", "2026-fix"] {
            assert!(is_kebab(good), "{good}");
        }
        for bad in [
            "",
            "Add-Login",
            "add--login",
            "-add",
            "add-",
            "add_login",
            "add login",
            "../x",
        ] {
            assert!(!is_kebab(bad), "{bad:?}");
        }
        assert_eq!(
            slugify("001 — User Auth & Login!").as_deref(),
            Some("001-user-auth-login")
        );
        assert_eq!(slugify("  ").as_deref(), None);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_skipped_in_listings_and_refused_when_named() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let outside = temp.path().join("outside");
        fs::create_dir_all(root.join("dir")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "secret").unwrap();
        fs::write(root.join("dir/real.txt"), "real").unwrap();
        symlink(outside.join("secret.txt"), root.join("dir/link.txt")).unwrap();
        symlink(&outside, root.join("linked-dir")).unwrap();

        assert_eq!(walk(&root, &root).unwrap(), ["dir/real.txt"]);
        assert!(matches!(
            read_text(&root, &root.join("dir/link.txt")),
            Err(SpecError::SymlinkRefused(_))
        ));
        assert!(matches!(
            read_text(&root, &root.join("linked-dir/secret.txt")),
            Err(SpecError::SymlinkRefused(_))
        ));
        assert!(matches!(
            write_atomic(&root, &root.join("linked-dir/new.txt"), "x"),
            Err(SpecError::SymlinkRefused(_))
        ));
        assert!(!outside.join("new.txt").exists());
        assert!(matches!(
            read_text(&root, &outside.join("secret.txt")),
            Err(SpecError::SymlinkRefused(_))
        ));
    }

    #[test]
    fn reads_are_bounded_and_utf8_only() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        assert_eq!(read_text(root, &root.join("missing.md")).unwrap(), None);
        fs::write(root.join("binary.md"), [0xff, 0xfe, 0x00]).unwrap();
        assert!(matches!(
            read_text(root, &root.join("binary.md")),
            Err(SpecError::Unreadable(_))
        ));
        let big = fs::File::create(root.join("big.md")).unwrap();
        big.set_len(MAX_FILE_BYTES + 1).unwrap();
        assert!(matches!(
            read_text(root, &root.join("big.md")),
            Err(SpecError::Unreadable(_))
        ));
        fs::create_dir(root.join("dir.md")).unwrap();
        assert!(matches!(
            read_text(root, &root.join("dir.md")),
            Err(SpecError::Unreadable(_))
        ));
    }

    #[test]
    fn atomic_write_creates_parents_and_leaves_no_temp_file() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let target = root.join("a/b/c.md");
        write_atomic(root, &target, "one").unwrap();
        write_atomic(root, &target, "two").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "two");
        assert_eq!(walk(root, root).unwrap(), ["a/b/c.md"]);
    }
}
