// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! The OpenSpec repository engine: open or create `openspec/`, list and load living specs
//! and changes, write change artifacts, validate, and archive.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::config::{CalendarDate, ChangeMetadata, ProjectConfig};
use crate::delta::DeltaSpec;
use crate::error::SpecError;
use crate::fsx::{self, Kind};
use crate::merge::{MergeCounts, merge_delta};
use crate::schema::{ArtifactState, ArtifactStatus, DEFAULT_SCHEMA, WorkflowSchema};
use crate::spec::SpecDoc;
use crate::tasks::{TaskList, TaskProgress};
use crate::validate::{Level, ValidationReport, validate_change, validate_spec};

pub const OPENSPEC_DIR: &str = "openspec";
const ARCHIVE_DIR: &str = "archive";
const METADATA_FILE: &str = ".openspec.yaml";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SpecSummary {
    /// Path of the spec folder below `openspec/specs/`, such as `auth` or `identity/auth`.
    pub capability: String,
    pub title: Option<String>,
    pub requirement_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CapabilityDelta {
    pub capability: String,
    /// Path of the delta file relative to the change directory.
    pub path: String,
    pub delta: DeltaSpec,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Change {
    pub slug: String,
    pub metadata: ChangeMetadata,
    /// Why `.openspec.yaml` could not be used, when it exists but is invalid.
    pub metadata_problem: Option<String>,
    pub proposal: Option<String>,
    pub design: Option<String>,
    pub tasks_markdown: Option<String>,
    pub tasks: TaskList,
    pub deltas: Vec<CapabilityDelta>,
    /// Markdown files under `specs/` that hold requirement sections but are not named
    /// `spec.md`, so a merge would silently skip them.
    pub stray_delta_files: Vec<String>,
    /// Every file in the change, relative to its directory.
    pub files: Vec<String>,
    pub artifacts: Vec<ArtifactStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChangeSummary {
    pub slug: String,
    pub skip_specs: bool,
    pub artifacts: Vec<ArtifactStatus>,
    pub tasks: TaskProgress,
    pub capabilities: Vec<String>,
}

/// Inputs for a new change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewChange {
    pub created: CalendarDate,
    pub goal: Option<String>,
    pub skip_specs: bool,
}

/// An artifact file inside a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeFile<'a> {
    Proposal,
    Design,
    Tasks,
    /// The delta for one capability path.
    SpecDelta(&'a str),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArchiveOptions {
    /// Archive even when `tasks.md` has unchecked items.
    pub allow_incomplete_tasks: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SpecUpdate {
    pub capability: String,
    /// Path relative to the repository root.
    pub path: String,
    pub created: bool,
    pub counts: MergeCounts,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ArchiveReceipt {
    pub change: String,
    /// Directory name under `openspec/changes/archive/`.
    pub archived_as: String,
    /// Path relative to the repository root.
    pub archive_path: String,
    pub specs: Vec<SpecUpdate>,
    pub warnings: Vec<String>,
}

fn has_date_prefix(name: &str) -> bool {
    name.len() > 11 && name.as_bytes()[10] == b'-' && CalendarDate::parse(&name[..10]).is_some()
}

fn capability_segments(capability: &str) -> Result<Vec<&str>, SpecError> {
    let segments: Vec<&str> = capability.split('/').collect();
    if segments.len() > 8 || !segments.iter().all(|segment| fsx::is_safe_segment(segment)) {
        return Err(SpecError::InvalidCapability(capability.to_owned()));
    }
    Ok(segments)
}

#[derive(Clone, Debug)]
pub struct OpenSpecRepo {
    root: PathBuf,
}

impl OpenSpecRepo {
    /// Opens a repository that already has an `openspec/` directory.
    pub fn open(repo_root: impl Into<PathBuf>) -> Result<Self, SpecError> {
        let repo = Self {
            root: repo_root.into(),
        };
        match fsx::kind(&repo.root, &repo.openspec())? {
            Some(Kind::Dir) => Ok(repo),
            _ => Err(SpecError::NotInitialized(repo.root)),
        }
    }

    /// Creates `openspec/` with `specs/`, `changes/archive/`, and a default `config.yaml`.
    /// Existing files are left as they are, so calling this twice changes nothing.
    pub fn init(repo_root: impl Into<PathBuf>) -> Result<Self, SpecError> {
        let repo = Self {
            root: repo_root.into(),
        };
        fsx::create_dir_all(&repo.root, &repo.specs_dir())?;
        fsx::create_dir_all(&repo.root, &repo.changes_dir().join(ARCHIVE_DIR))?;
        let config = repo.openspec().join("config.yaml");
        if fsx::kind(&repo.root, &config)?.is_none() {
            fsx::write_atomic(&repo.root, &config, &ProjectConfig::default().render())?;
        }
        Ok(repo)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn openspec(&self) -> PathBuf {
        self.root.join(OPENSPEC_DIR)
    }

    fn specs_dir(&self) -> PathBuf {
        self.openspec().join("specs")
    }

    fn changes_dir(&self) -> PathBuf {
        self.openspec().join("changes")
    }

    /// The only place a change name becomes a path.
    fn change_dir(&self, slug: &str) -> Result<PathBuf, SpecError> {
        if !fsx::is_safe_segment(slug) || slug == ARCHIVE_DIR {
            return Err(SpecError::InvalidChangeName(slug.to_owned()));
        }
        Ok(self.changes_dir().join(slug))
    }

    /// The only place a capability path becomes a path.
    fn spec_path(&self, capability: &str) -> Result<PathBuf, SpecError> {
        let mut path = self.specs_dir();
        path.extend(capability_segments(capability)?);
        Ok(path.join("spec.md"))
    }

    fn relative(&self, path: &Path) -> String {
        path.strip_prefix(&self.root)
            .unwrap_or(path)
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/")
    }

    pub fn config(&self) -> Result<ProjectConfig, SpecError> {
        let path = self.openspec().join("config.yaml");
        match fsx::read_text(&self.root, &path)? {
            None => Ok(ProjectConfig::default()),
            Some(text) => {
                ProjectConfig::parse(&text).map_err(|source| SpecError::Metadata { path, source })
            }
        }
    }

    /// Loads a workflow schema: `openspec/schemas/<name>/schema.yaml` if present, otherwise
    /// the built-in `spec-driven` schema for that name.
    pub fn schema(&self, name: &str) -> Result<WorkflowSchema, SpecError> {
        if !fsx::is_safe_segment(name) {
            return Err(SpecError::SchemaNotFound(name.to_owned()));
        }
        let path = self
            .openspec()
            .join("schemas")
            .join(name)
            .join("schema.yaml");
        match fsx::read_text(&self.root, &path)? {
            Some(text) => {
                WorkflowSchema::parse(&text).map_err(|source| SpecError::Schema { path, source })
            }
            None if name == DEFAULT_SCHEMA => Ok(WorkflowSchema::spec_driven()),
            None => Err(SpecError::SchemaNotFound(name.to_owned())),
        }
    }

    /// Capability paths that have a `spec.md`, sorted.
    pub fn list_specs(&self) -> Result<Vec<SpecSummary>, SpecError> {
        let mut out = Vec::new();
        for file in fsx::walk(&self.root, &self.specs_dir())? {
            let Some(capability) = file.strip_suffix("/spec.md") else {
                continue;
            };
            if capability_segments(capability).is_err() {
                continue;
            }
            let spec = self.load_spec(capability)?;
            out.push(SpecSummary {
                capability: capability.to_owned(),
                title: spec.title,
                requirement_count: spec.requirements.len(),
            });
        }
        Ok(out)
    }

    pub fn read_spec(&self, capability: &str) -> Result<String, SpecError> {
        let path = self.spec_path(capability)?;
        fsx::read_text(&self.root, &path)?
            .ok_or_else(|| SpecError::SpecNotFound(capability.to_owned()))
    }

    pub fn load_spec(&self, capability: &str) -> Result<SpecDoc, SpecError> {
        Ok(SpecDoc::parse(&self.read_spec(capability)?))
    }

    pub fn validate_spec(&self, capability: &str) -> Result<ValidationReport, SpecError> {
        let path = format!("specs/{capability}/spec.md");
        Ok(validate_spec(&path, &self.read_spec(capability)?))
    }

    fn change_names(&self, dir: &Path) -> Result<Vec<String>, SpecError> {
        Ok(fsx::entries(&self.root, dir)?
            .into_iter()
            .filter(|(name, kind)| {
                *kind == Kind::Dir && name != ARCHIVE_DIR && fsx::is_safe_segment(name)
            })
            .map(|(name, _)| name)
            .collect())
    }

    /// Active changes, sorted by name.
    pub fn list_changes(&self) -> Result<Vec<ChangeSummary>, SpecError> {
        self.change_names(&self.changes_dir())?
            .iter()
            .map(|slug| {
                let change = self.load_change(slug)?;
                Ok(ChangeSummary {
                    slug: change.slug,
                    skip_specs: change.metadata.skip_specs,
                    artifacts: change.artifacts,
                    tasks: change.tasks.progress(),
                    capabilities: change.deltas.into_iter().map(|d| d.capability).collect(),
                })
            })
            .collect()
    }

    /// Directory names under `openspec/changes/archive/`, sorted.
    pub fn list_archived(&self) -> Result<Vec<String>, SpecError> {
        self.change_names(&self.changes_dir().join(ARCHIVE_DIR))
    }

    pub fn load_change(&self, slug: &str) -> Result<Change, SpecError> {
        let dir = self.change_dir(slug)?;
        if fsx::kind(&self.root, &dir)? != Some(Kind::Dir) {
            return Err(SpecError::ChangeNotFound(slug.to_owned()));
        }
        let read = |name: &str| fsx::read_text(&self.root, &dir.join(name));

        let fallback = || {
            ChangeMetadata::new(
                &self
                    .config()
                    .map(|c| c.schema)
                    .unwrap_or_else(|_| DEFAULT_SCHEMA.to_owned()),
            )
        };
        let (metadata, mut metadata_problem) = match read(METADATA_FILE)? {
            None => (fallback(), None),
            Some(text) => match ChangeMetadata::parse(&text) {
                Ok(metadata) => (metadata, None),
                Err(error) => (fallback(), Some(error.to_string())),
            },
        };
        let schema = match self.schema(&metadata.schema) {
            Ok(schema) => schema,
            Err(error) => {
                metadata_problem.get_or_insert(error.to_string());
                WorkflowSchema::spec_driven()
            }
        };

        let files = fsx::walk(&self.root, &dir)?;
        let mut deltas = Vec::new();
        let mut stray_delta_files = Vec::new();
        for file in files
            .iter()
            .filter(|f| f.starts_with("specs/") && f.ends_with(".md"))
        {
            let capability = file
                .strip_prefix("specs/")
                .and_then(|rest| rest.strip_suffix("/spec.md"))
                .filter(|capability| capability_segments(capability).is_ok());
            let Some(text) = read(file)? else { continue };
            let delta = DeltaSpec::parse(&text);
            match capability {
                Some(capability) => deltas.push(CapabilityDelta {
                    capability: capability.to_owned(),
                    path: file.clone(),
                    delta,
                }),
                None if delta.has_delta_sections && file != "specs/spec.md" => {
                    stray_delta_files.push(file.clone());
                }
                None => {}
            }
        }

        let tasks_markdown = read("tasks.md")?;
        Ok(Change {
            slug: slug.to_owned(),
            artifacts: schema.status(&files, metadata.skip_specs),
            metadata,
            metadata_problem,
            proposal: read("proposal.md")?,
            design: read("design.md")?,
            tasks: tasks_markdown
                .as_deref()
                .map(TaskList::parse)
                .unwrap_or_default(),
            tasks_markdown,
            deltas,
            stray_delta_files,
            files,
        })
    }

    /// Creates `openspec/changes/<slug>/` with its `.openspec.yaml`.
    pub fn create_change(&self, slug: &str, new: &NewChange) -> Result<Change, SpecError> {
        if !fsx::is_kebab(slug) {
            return Err(SpecError::InvalidChangeName(slug.to_owned()));
        }
        let dir = self.change_dir(slug)?;
        if fsx::kind(&self.root, &dir)?.is_some() {
            return Err(SpecError::ChangeExists(slug.to_owned()));
        }
        let metadata = ChangeMetadata {
            created: Some(new.created),
            goal: new.goal.clone(),
            skip_specs: new.skip_specs,
            ..ChangeMetadata::new(&self.config()?.schema)
        };
        fsx::write_atomic(&self.root, &dir.join(METADATA_FILE), &metadata.render())?;
        self.load_change(slug)
    }

    /// Writes one artifact of an existing change, replacing any previous content.
    pub fn write_change_file(
        &self,
        slug: &str,
        file: ChangeFile<'_>,
        content: &str,
    ) -> Result<(), SpecError> {
        let dir = self.change_dir(slug)?;
        if fsx::kind(&self.root, &dir)? != Some(Kind::Dir) {
            return Err(SpecError::ChangeNotFound(slug.to_owned()));
        }
        let path = match file {
            ChangeFile::Proposal => dir.join("proposal.md"),
            ChangeFile::Design => dir.join("design.md"),
            ChangeFile::Tasks => dir.join("tasks.md"),
            ChangeFile::SpecDelta(capability) => {
                let mut path = dir.join("specs");
                path.extend(capability_segments(capability)?);
                path.join("spec.md")
            }
        };
        fsx::write_atomic(&self.root, &path, content)
    }

    pub fn validate_change(&self, slug: &str) -> Result<ValidationReport, SpecError> {
        let change = self.load_change(slug)?;
        Ok(self.validate_loaded(&change))
    }

    fn validate_loaded(&self, change: &Change) -> ValidationReport {
        validate_change(change, &|capability| self.read_spec(capability).ok())
    }

    /// Merges the change's deltas into the living specs and moves the change to
    /// `openspec/changes/archive/<date>-<slug>/`.
    ///
    /// Every merged spec is computed and validated before the first write, so a change that
    /// cannot be archived leaves the repository untouched. If the process stops between the
    /// spec writes and the move, running the archive again finishes it: operations that
    /// already landed are recognised and skipped.
    pub fn archive_change(
        &self,
        slug: &str,
        date: CalendarDate,
        options: ArchiveOptions,
    ) -> Result<ArchiveReceipt, SpecError> {
        let change = self.load_change(slug)?;
        let source = self.change_dir(slug)?;
        let archived_as = if has_date_prefix(slug) {
            slug.to_owned()
        } else {
            format!("{date}-{slug}")
        };
        let archive_root = self.changes_dir().join(ARCHIVE_DIR);
        let destination = archive_root.join(&archived_as);
        if fsx::kind(&self.root, &destination)?.is_some() {
            return Err(SpecError::ArchiveExists(archived_as));
        }

        let report = self.validate_loaded(&change);
        if !report.is_valid(false) {
            return Err(SpecError::ValidationFailed {
                slug: slug.to_owned(),
                report,
            });
        }
        let progress = change.tasks.progress();
        if !progress.is_complete() && !options.allow_incomplete_tasks {
            return Err(SpecError::IncompleteTasks {
                slug: slug.to_owned(),
                remaining: progress.remaining(),
            });
        }

        let mut warnings: Vec<String> = report
            .issues
            .iter()
            .filter(|issue| issue.level == Level::Warning)
            .map(|issue| format!("{}: {}", issue.path, issue.message))
            .collect();
        if !progress.is_complete() {
            warnings.push(format!(
                "archived with {} unfinished task(s)",
                progress.remaining()
            ));
        }

        let mut writes: Vec<(PathBuf, String, SpecUpdate)> = Vec::new();
        for capability_delta in &change.deltas {
            let capability = capability_delta.capability.as_str();
            let path = self.spec_path(capability)?;
            let existing = fsx::read_text(&self.root, &path)?;
            let outcome = merge_delta(
                capability,
                slug,
                existing.as_deref(),
                &capability_delta.delta,
            )
            .map_err(|source| SpecError::Merge {
                capability: capability.to_owned(),
                source,
            })?;
            let relative = self.relative(&path);
            let merged_report = validate_spec(&relative, &outcome.content);
            if !merged_report.is_valid(false) {
                return Err(SpecError::MergedSpecInvalid {
                    capability: capability.to_owned(),
                    report: merged_report,
                });
            }
            warnings.extend(
                outcome
                    .warnings
                    .iter()
                    .map(|w| format!("{capability}: {w}")),
            );
            if outcome.counts.total() > 0 {
                writes.push((
                    path,
                    outcome.content,
                    SpecUpdate {
                        capability: capability.to_owned(),
                        path: relative,
                        created: outcome.created,
                        counts: outcome.counts,
                    },
                ));
            }
        }

        // Stage every spec beside its destination first, so the window in which some specs are
        // updated and others are not is a handful of renames.
        for (index, (path, content, _)) in writes.iter().enumerate() {
            if let Err(error) = fsx::stage(&self.root, path, content) {
                writes[..=index]
                    .iter()
                    .for_each(|(staged, _, _)| fsx::discard(staged));
                return Err(error);
            }
        }
        for (path, _, _) in &writes {
            fsx::commit(&self.root, path)?;
        }
        fsx::create_dir_all(&self.root, &archive_root)?;
        fsx::rename(&self.root, &source, &destination)?;

        Ok(ArchiveReceipt {
            change: slug.to_owned(),
            archive_path: self.relative(&destination),
            archived_as,
            specs: writes.into_iter().map(|(_, _, update)| update).collect(),
            warnings,
        })
    }
}

impl Change {
    /// A plain-text overview of the change: artifact progress, proposed requirement
    /// operations per capability, and open tasks.
    pub fn summary_markdown(&self) -> String {
        let mut out = format!("# Change: {}\n\n", self.slug);
        let progress = self.tasks.progress();
        out.push_str(&format!(
            "Workflow: {} | Tasks: {} of {} done{}\n\n## Artifacts\n\n",
            self.metadata.schema,
            progress.done,
            progress.total,
            if self.metadata.skip_specs {
                " | Spec deltas skipped (behaviour unchanged)"
            } else {
                ""
            }
        ));
        for (index, artifact) in self.artifacts.iter().enumerate() {
            let state = match artifact.state {
                ArtifactState::Done => "done".to_owned(),
                ArtifactState::Skipped => "skipped".to_owned(),
                ArtifactState::Ready => "ready to write".to_owned(),
                ArtifactState::Blocked => format!("waiting on {}", artifact.missing.join(", ")),
            };
            out.push_str(&format!(
                "{}. {} (`{}`): {state}\n",
                index + 1,
                artifact.id,
                artifact.generates
            ));
        }
        if !self.deltas.is_empty() {
            out.push_str("\n## Spec deltas\n");
        }
        for capability_delta in &self.deltas {
            let delta = &capability_delta.delta;
            out.push_str(&format!("\n### {}\n\n", capability_delta.capability));
            for (label, requirements) in [("ADDED", &delta.added), ("MODIFIED", &delta.modified)] {
                for requirement in requirements {
                    out.push_str(&format!("- {label}: {}\n", requirement.name));
                    for scenario in &requirement.scenarios {
                        out.push_str(&format!("  - Scenario: {}\n", scenario.title));
                    }
                }
            }
            for removed in &delta.removed {
                out.push_str(&format!("- REMOVED: {}\n", removed.name));
            }
            for rename in &delta.renamed {
                out.push_str(&format!("- RENAMED: {} -> {}\n", rename.from, rename.to));
            }
        }
        let open: Vec<&str> = self
            .tasks
            .groups
            .iter()
            .flat_map(|group| &group.tasks)
            .filter(|task| !task.done)
            .map(|task| task.text.as_str())
            .collect();
        if !open.is_empty() {
            out.push_str("\n## Open tasks\n\n");
            for task in open {
                out.push_str(&format!("- [ ] {task}\n"));
            }
        }
        out
    }
}
