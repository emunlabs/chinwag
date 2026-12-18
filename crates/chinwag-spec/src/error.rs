// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use thiserror::Error;

use crate::config::MetadataError;
use crate::merge::MergeError;
use crate::schema::SchemaError;
use crate::validate::ValidationReport;

#[derive(Debug, Error)]
pub enum SpecError {
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{}: {source}", path.display())]
    Metadata {
        path: PathBuf,
        #[source]
        source: MetadataError,
    },
    #[error("{}: {source}", path.display())]
    Schema {
        path: PathBuf,
        #[source]
        source: SchemaError,
    },
    #[error("`{0}` is not a valid change name; use lower-case words joined by hyphens")]
    InvalidChangeName(String),
    #[error("`{0}` is not a valid capability path")]
    InvalidCapability(String),
    #[error("no `openspec` directory in {}", .0.display())]
    NotInitialized(PathBuf),
    #[error("change `{0}` does not exist")]
    ChangeNotFound(String),
    #[error("change `{0}` already exists")]
    ChangeExists(String),
    #[error("spec `{0}` does not exist")]
    SpecNotFound(String),
    #[error("workflow schema `{0}` is not defined")]
    SchemaNotFound(String),
    #[error("{} is a symbolic link or is reached through one", .0.display())]
    SymlinkRefused(PathBuf),
    #[error("{} is not a regular UTF-8 text file within the size limit", .0.display())]
    Unreadable(PathBuf),
    #[error("capability `{capability}`: {source}")]
    Merge {
        capability: String,
        #[source]
        source: MergeError,
    },
    #[error("change `{slug}` has validation errors")]
    ValidationFailed {
        slug: String,
        report: ValidationReport,
    },
    #[error("the spec for `{capability}` would be invalid after the merge")]
    MergedSpecInvalid {
        capability: String,
        report: ValidationReport,
    },
    #[error("change `{slug}` has {remaining} unfinished task(s)")]
    IncompleteTasks { slug: String, remaining: usize },
    #[error("archive `{0}` already exists")]
    ArchiveExists(String),
    #[error("`{0}` already exists and was left untouched")]
    DestinationExists(String),
    #[error("`{0}` was not found in the detected spec folders")]
    ImportSourceNotFound(String),
}
