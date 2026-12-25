// Copyright (c) 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
//! Operator policy is loaded separately from the untrusted plan and manifest.
use serde::Deserialize;
use std::{
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveTargetPolicyV1 {
    schema: u32,
    pub(crate) account_id: String,
    pub(crate) bucket: String,
    pub(crate) credential_ref: String,
}

impl ArchiveTargetPolicyV1 {
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        let path = match path {
            Some(p) => p.to_owned(),
            None => PathBuf::from(
                std::env::var_os("HOME").ok_or("archive policy requires HOME or --policy")?,
            )
            .join(".chinwag/archive-policy.toml"),
        };
        if !path.is_absolute() {
            return Err("archive policy requires an absolute path".into());
        }
        let dir = path
            .parent()
            .ok_or("archive policy needs a private directory")?;
        crate::store::private_dir(dir)?;
        for parent in dir.ancestors() {
            for marker in [".git", ".jj"] {
                match parent.join(marker).symlink_metadata() {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    _ => return Err("archive policy must be outside the checkout".into()),
                }
            }
        }
        let file = crate::namespace::open_checked(&path, false)?;
        if file
            .metadata()
            .map_err(|_| "archive policy metadata")?
            .mode()
            & 0o7777
            != 0o600
        {
            return Err("archive policy must have mode 0600".into());
        }
        let mut text = String::new();
        file.take(4097)
            .read_to_string(&mut text)
            .map_err(|_| "cannot read archive policy")?;
        if text.len() > 4096 {
            return Err("oversized archive policy".into());
        }
        let policy: Self = toml::from_str(&text).map_err(|_| "invalid archive policy TOML")?;
        policy.validate()?;
        Ok(policy)
    }

    pub(crate) fn service(&self) -> Result<&str, String> {
        self.credential_ref
            .strip_prefix("macos-keychain:")
            .filter(|s| {
                (1..=128).contains(&s.len())
                    && s.as_bytes()[0].is_ascii_alphanumeric()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
            .ok_or_else(|| "invalid archive credential reference".into())
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.schema != 1
            || self.account_id.len() != 32
            || !self
                .account_id
                .bytes()
                .all(|b| b.is_ascii_digit() || b"abcdef".contains(&b))
            || !(3..=63).contains(&self.bucket.len())
            || self.bucket.starts_with('-')
            || self.bucket.ends_with('-')
            || !self
                .bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("invalid archive account or bucket".into());
        }
        self.service()?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    pub const ACCOUNT: &str = "1234567890abcdef1234567890abcdef";
    pub const BUCKET: &str = "acme-archive";
    pub const CREDENTIAL_REF: &str = "macos-keychain:acme-archive-readonly";
    pub fn policy() -> ArchiveTargetPolicyV1 {
        ArchiveTargetPolicyV1 {
            schema: 1,
            account_id: ACCOUNT.into(),
            bucket: BUCKET.into(),
            credential_ref: CREDENTIAL_REF.into(),
        }
    }
    #[test]
    fn rejects_noncanonical_targets() {
        for bucket in ["ab", "bad/bucket", "shared?x", "-acme", "acme-", "ACME"] {
            let mut p = policy();
            p.bucket = bucket.into();
            assert!(p.validate().is_err());
        }
        let mut p = policy();
        p.account_id = "z".repeat(32);
        assert!(p.validate().is_err());
        let mut p = policy();
        p.credential_ref = "macos-keychain:".into();
        assert!(p.validate().is_err());
    }
}
