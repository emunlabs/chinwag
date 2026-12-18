// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Native OpenSpec engine, read-only spec importers, local setup discovery and isolated Git helpers.
#![forbid(unsafe_code)]

pub mod config;
pub mod delta;
pub mod error;
mod fsx;
pub mod git;
pub mod import;
pub mod interrogate;
mod markdown;
pub mod merge;
pub mod repo;
pub mod schema;
pub mod spec;
pub mod tasks;
pub mod validate;
pub mod yaml;

pub use config::{CalendarDate, ChangeMetadata, ProjectConfig};
pub use delta::DeltaSpec;
pub use error::SpecError;
pub use git::{HardenedGit, RefName, Revision, TreeSanitizer};
pub use import::{
    SpecFormat, SpecWorkspaceView, detect_spec_formats, import_to_openspec, load_workspace_view,
};
pub use interrogate::{
    OrgBlueprint, ProbeEnv, SetupReport, interrogate_local_setup, interrogate_with,
};
pub use repo::{ArchiveOptions, ArchiveReceipt, Change, ChangeFile, NewChange, OpenSpecRepo};
pub use schema::WorkflowSchema;
pub use spec::{Requirement, Scenario, SpecDoc};
pub use tasks::{TaskList, TaskProgress};
pub use validate::{Level, ValidationReport};
