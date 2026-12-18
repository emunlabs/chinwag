// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Read-only importers. A repository that already keeps specs in GitHub Spec Kit layout
//! (`.specify/memory/constitution.md`, `specs/<nnn>-*/{spec,plan,tasks}.md`) or Superpowers
//! layout (`docs/superpowers/{specs,plans}/*.md`) is shown next to native OpenSpec content
//! in one [`SpecWorkspaceView`]. Building the view never writes. [`import_to_openspec`]
//! copies one item into a new OpenSpec change and leaves the source files as they are.

use std::path::Path;

use serde::Serialize;

use crate::config::CalendarDate;
use crate::error::SpecError;
use crate::fsx::{self, Kind};
use crate::markdown::{contains_word, fence_mask, heading, normalize, strip_prefix_ignore_case};
use crate::repo::{ChangeFile, NewChange, OPENSPEC_DIR, OpenSpecRepo};
use crate::schema::ArtifactState;
use crate::spec::{Scenario, Step, StepKeyword};
use crate::tasks::{TaskList, TaskProgress};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecFormat {
    OpenSpec,
    SpecKit,
    Superpowers,
}

impl SpecFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::OpenSpec => "OpenSpec",
            Self::SpecKit => "Spec Kit",
            Self::Superpowers => "Superpowers",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    LivingSpec,
    ActiveChange,
    ArchivedChange,
    /// A Spec Kit feature folder.
    Feature,
    /// A Superpowers design document.
    Design,
    /// A Superpowers implementation plan.
    Plan,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DocRole {
    Proposal,
    Spec,
    Design,
    Plan,
    Tasks,
    Principles,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ViewDocument {
    pub role: DocRole,
    /// Path relative to the repository root.
    pub path: String,
    pub title: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Added,
    Modified,
    Removed,
    Renamed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ViewRequirement {
    /// Source identifier such as `FR-001`, when the format has one.
    pub id: Option<String>,
    pub name: String,
    pub text: String,
    pub normative: bool,
    pub scenarios: Vec<Scenario>,
    /// Set for requirements proposed by an OpenSpec change.
    pub operation: Option<Operation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepState {
    Done,
    Skipped,
    Pending,
}

/// One stage of an item's workflow, for completion badges.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ViewStep {
    pub id: String,
    pub state: StepState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SpecItem {
    pub format: SpecFormat,
    pub kind: ItemKind,
    pub id: String,
    pub title: String,
    /// `true` for everything that is not native OpenSpec content.
    pub read_only: bool,
    pub documents: Vec<ViewDocument>,
    pub requirements: Vec<ViewRequirement>,
    pub steps: Vec<ViewStep>,
    pub tasks: TaskProgress,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SpecWorkspaceView {
    pub formats: Vec<SpecFormat>,
    /// The Spec Kit constitution, when present.
    pub principles: Option<ViewDocument>,
    pub items: Vec<SpecItem>,
    /// Paths that were skipped because they could not be read safely, with the reason.
    pub skipped: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ImportReceipt {
    pub change: String,
    /// Files written, relative to the repository root.
    pub written: Vec<String>,
    /// What a person still has to do before the change validates.
    pub needs_attention: Vec<String>,
}

const SPECKIT_DIR: &str = ".specify";
const SPECKIT_CONSTITUTION: &str = ".specify/memory/constitution.md";
const SUPERPOWERS_SPECS: &str = "docs/superpowers/specs";
const SUPERPOWERS_PLANS: &str = "docs/superpowers/plans";

fn is_feature_dir(name: &str) -> bool {
    let digits = name.bytes().take_while(u8::is_ascii_digit).count();
    digits >= 1
        && name[digits..].starts_with('-')
        && name.len() > digits + 1
        && fsx::is_safe_segment(name)
}

fn feature_dirs(root: &Path) -> Vec<String> {
    fsx::entries(root, &root.join("specs"))
        .unwrap_or_default()
        .into_iter()
        .filter(|(name, kind)| *kind == Kind::Dir && is_feature_dir(name))
        .map(|(name, _)| name)
        .collect()
}

fn markdown_files(root: &Path, relative_dir: &str) -> Vec<String> {
    fsx::entries(root, &root.join(relative_dir))
        .unwrap_or_default()
        .into_iter()
        .filter(|(name, kind)| *kind == Kind::File && name.ends_with(".md"))
        .map(|(name, _)| name)
        .collect()
}

fn is_dir(root: &Path, relative: &str) -> bool {
    matches!(fsx::kind(root, &root.join(relative)), Ok(Some(Kind::Dir)))
}

/// Spec layouts present in the repository, in a fixed order. Detection only lists directories.
pub fn detect_spec_formats(repo_root: &Path) -> Vec<SpecFormat> {
    let mut formats = Vec::new();
    if is_dir(repo_root, OPENSPEC_DIR) {
        formats.push(SpecFormat::OpenSpec);
    }
    let has_feature_spec = feature_dirs(repo_root).iter().any(|dir| {
        matches!(
            fsx::kind(
                repo_root,
                &repo_root.join("specs").join(dir).join("spec.md")
            ),
            Ok(Some(Kind::File))
        )
    });
    if is_dir(repo_root, SPECKIT_DIR) || has_feature_spec {
        formats.push(SpecFormat::SpecKit);
    }
    if !markdown_files(repo_root, SUPERPOWERS_SPECS).is_empty()
        || !markdown_files(repo_root, SUPERPOWERS_PLANS).is_empty()
    {
        formats.push(SpecFormat::Superpowers);
    }
    formats
}

fn first_title(markdown: &str) -> Option<String> {
    let normalized = normalize(markdown);
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mask = fence_mask(&lines);
    lines.iter().zip(mask).find_map(|(line, fenced)| {
        heading(line)
            .filter(|(level, _)| !fenced && *level == 1)
            .map(|(_, title)| title.to_owned())
    })
}

fn strip_title_prefix(title: &str) -> &str {
    ["Feature Specification:", "Implementation Plan:", "Tasks:"]
        .iter()
        .find_map(|prefix| strip_prefix_ignore_case(title, prefix))
        .map_or(title, str::trim)
}

/// Splits `**Given** a, **When** b, **Then** c` into steps.
fn inline_steps(text: &str) -> Vec<Step> {
    let mut marks: Vec<(usize, usize, StepKeyword)> = Vec::new();
    let mut cursor = 0;
    while let Some(open) = text[cursor..].find("**").map(|i| cursor + i) {
        let Some(close) = text[open + 2..].find("**").map(|i| open + 2 + i) else {
            break;
        };
        let label = text[open + 2..close].trim().trim_end_matches(':');
        let keyword = [
            StepKeyword::Given,
            StepKeyword::When,
            StepKeyword::Then,
            StepKeyword::And,
            StepKeyword::But,
        ]
        .into_iter()
        .find(|keyword| keyword.as_str().eq_ignore_ascii_case(label));
        if let Some(keyword) = keyword {
            marks.push((open, close + 2, keyword));
        }
        cursor = close + 2;
    }
    marks
        .iter()
        .enumerate()
        .map(|(index, (_, end, keyword))| {
            let until = marks.get(index + 1).map_or(text.len(), |next| next.0);
            Step {
                keyword: *keyword,
                text: text[*end..until]
                    .trim()
                    .trim_start_matches(':')
                    .trim()
                    .trim_end_matches(',')
                    .trim_end()
                    .to_owned(),
            }
        })
        .collect()
}

/// `**FR-001**: text` or `**FR-001** text` at the start of a list item.
fn functional_requirement(line: &str) -> Option<(String, String)> {
    let item = line.trim().strip_prefix(['-', '*'])?.trim_start();
    let (id, rest) = item.strip_prefix("**")?.split_once("**")?;
    let id = id.trim_end_matches(':');
    let (prefix, number) = id.split_once('-')?;
    let shaped = (2..=4).contains(&prefix.len())
        && prefix.bytes().all(|b| b.is_ascii_uppercase())
        && (1..=5).contains(&number.len())
        && number.bytes().all(|b| b.is_ascii_digit());
    let text = rest.trim_start_matches(':').trim();
    (shaped && prefix == "FR" && !text.is_empty()).then(|| (id.to_owned(), text.to_owned()))
}

fn numbered_item(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    (digits > 0)
        .then(|| trimmed[digits..].strip_prefix(['.', ')']))
        .flatten()
        .map(str::trim)
}

/// Functional requirements and acceptance scenarios of a Spec Kit `spec.md`.
fn spec_kit_requirements(markdown: &str) -> Vec<ViewRequirement> {
    let normalized = normalize(markdown);
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mask = fence_mask(&lines);
    let mut requirements = Vec::new();
    let mut story: Option<ViewRequirement> = None;
    for (line, fenced) in lines.iter().zip(mask) {
        if fenced {
            continue;
        }
        if let Some((level, title)) = heading(line) {
            requirements.extend(story.take().filter(|s| !s.scenarios.is_empty()));
            if level == 3 && strip_prefix_ignore_case(title, "User Story").is_some() {
                story = Some(ViewRequirement {
                    id: None,
                    name: title.to_owned(),
                    text: String::new(),
                    normative: false,
                    scenarios: Vec::new(),
                    operation: None,
                });
            }
        } else if let Some((id, text)) = functional_requirement(line) {
            requirements.push(ViewRequirement {
                name: id.clone(),
                id: Some(id),
                normative: contains_word(&text, "MUST") || contains_word(&text, "SHALL"),
                text,
                scenarios: Vec::new(),
                operation: None,
            });
        } else if let Some(current) = story.as_mut()
            && let Some(item) = numbered_item(line)
        {
            let steps = inline_steps(item);
            if !steps.is_empty() {
                current.scenarios.push(Scenario {
                    title: format!("Acceptance scenario {}", current.scenarios.len() + 1),
                    labelled: true,
                    steps,
                    has_body: true,
                });
            }
        }
    }
    requirements.extend(story.filter(|s| !s.scenarios.is_empty()));
    requirements
}

struct Reader<'a> {
    root: &'a Path,
    skipped: Vec<String>,
}

impl Reader<'_> {
    /// Reads a repository-relative file. Problems are recorded and reported as absent.
    fn read(&mut self, relative: &str) -> Option<String> {
        match fsx::read_text(self.root, &self.root.join(relative)) {
            Ok(text) => text,
            Err(error) => {
                self.skipped.push(format!("{relative}: {}", reason(&error)));
                None
            }
        }
    }
}

/// A short reason that does not repeat absolute paths.
fn reason(error: &SpecError) -> &'static str {
    match error {
        SpecError::SymlinkRefused(_) => "symbolic links are not followed",
        SpecError::Unreadable(_) => "not a readable text file",
        SpecError::Metadata { .. } | SpecError::Schema { .. } => "the settings file is invalid",
        _ => "could not be read",
    }
}

fn pending_or_done(present: bool) -> StepState {
    if present {
        StepState::Done
    } else {
        StepState::Pending
    }
}

fn spec_kit_items(reader: &mut Reader<'_>, view: &mut SpecWorkspaceView) {
    if let Some(text) = reader.read(SPECKIT_CONSTITUTION) {
        view.principles = Some(ViewDocument {
            role: DocRole::Principles,
            path: SPECKIT_CONSTITUTION.to_owned(),
            title: first_title(&text),
        });
    }
    for dir in feature_dirs(reader.root) {
        let path = |file: &str| format!("specs/{dir}/{file}");
        let spec = reader.read(&path("spec.md"));
        let plan = reader.read(&path("plan.md"));
        let tasks = reader.read(&path("tasks.md"));
        if spec.is_none() && plan.is_none() && tasks.is_none() {
            continue;
        }
        let mut documents = Vec::new();
        for (role, file, text) in [
            (DocRole::Spec, "spec.md", &spec),
            (DocRole::Plan, "plan.md", &plan),
            (DocRole::Tasks, "tasks.md", &tasks),
        ] {
            if let Some(text) = text {
                documents.push(ViewDocument {
                    role,
                    path: path(file),
                    title: first_title(text),
                });
            }
        }
        let title = spec
            .as_deref()
            .and_then(first_title)
            .map(|title| strip_title_prefix(&title).to_owned())
            .unwrap_or_else(|| dir.clone());
        view.items.push(SpecItem {
            format: SpecFormat::SpecKit,
            kind: ItemKind::Feature,
            title,
            read_only: true,
            requirements: spec
                .as_deref()
                .map(spec_kit_requirements)
                .unwrap_or_default(),
            steps: vec![
                ViewStep {
                    id: "spec".to_owned(),
                    state: pending_or_done(spec.is_some()),
                },
                ViewStep {
                    id: "plan".to_owned(),
                    state: pending_or_done(plan.is_some()),
                },
                ViewStep {
                    id: "tasks".to_owned(),
                    state: pending_or_done(tasks.is_some()),
                },
            ],
            tasks: tasks
                .as_deref()
                .map(|t| TaskList::parse(t).progress())
                .unwrap_or_default(),
            documents,
            id: dir,
        });
    }
}

fn superpowers_items(reader: &mut Reader<'_>, view: &mut SpecWorkspaceView) {
    for (dir, kind, role) in [
        (SUPERPOWERS_SPECS, ItemKind::Design, DocRole::Design),
        (SUPERPOWERS_PLANS, ItemKind::Plan, DocRole::Plan),
    ] {
        for file in markdown_files(reader.root, dir) {
            let path = format!("{dir}/{file}");
            let Some(text) = reader.read(&path) else {
                continue;
            };
            let stem = file.trim_end_matches(".md").to_owned();
            let title = first_title(&text);
            view.items.push(SpecItem {
                format: SpecFormat::Superpowers,
                kind,
                title: title.clone().unwrap_or_else(|| stem.clone()),
                read_only: true,
                documents: vec![ViewDocument { role, path, title }],
                requirements: Vec::new(),
                steps: vec![ViewStep {
                    id: if kind == ItemKind::Design {
                        "design"
                    } else {
                        "plan"
                    }
                    .to_owned(),
                    state: StepState::Done,
                }],
                tasks: TaskList::parse(&text).progress(),
                id: stem,
            });
        }
    }
}

fn open_spec_items(reader: &mut Reader<'_>, view: &mut SpecWorkspaceView) -> Result<(), SpecError> {
    let repo = OpenSpecRepo::open(reader.root)?;
    for summary in repo.list_specs()? {
        let spec = repo.load_spec(&summary.capability)?;
        view.items.push(SpecItem {
            format: SpecFormat::OpenSpec,
            kind: ItemKind::LivingSpec,
            title: spec.title.unwrap_or_else(|| summary.capability.clone()),
            read_only: false,
            documents: vec![ViewDocument {
                role: DocRole::Spec,
                path: format!("{OPENSPEC_DIR}/specs/{}/spec.md", summary.capability),
                title: None,
            }],
            requirements: spec
                .requirements
                .into_iter()
                .map(|r| ViewRequirement {
                    id: None,
                    normative: r.is_normative(),
                    name: r.name,
                    text: r.description,
                    scenarios: r.scenarios,
                    operation: None,
                })
                .collect(),
            steps: Vec::new(),
            tasks: TaskProgress::default(),
            id: summary.capability,
        });
    }
    for summary in repo.list_changes()? {
        let change = repo.load_change(&summary.slug)?;
        let base = format!("{OPENSPEC_DIR}/changes/{}", change.slug);
        let mut documents = Vec::new();
        for (role, file, present) in [
            (DocRole::Proposal, "proposal.md", change.proposal.is_some()),
            (DocRole::Design, "design.md", change.design.is_some()),
            (DocRole::Tasks, "tasks.md", change.tasks_markdown.is_some()),
        ] {
            if present {
                documents.push(ViewDocument {
                    role,
                    path: format!("{base}/{file}"),
                    title: None,
                });
            }
        }
        let mut requirements = Vec::new();
        for capability_delta in &change.deltas {
            documents.push(ViewDocument {
                role: DocRole::Spec,
                path: format!("{base}/{}", capability_delta.path),
                title: Some(capability_delta.capability.clone()),
            });
            let delta = &capability_delta.delta;
            for (operation, list) in [
                (Operation::Added, &delta.added),
                (Operation::Modified, &delta.modified),
            ] {
                requirements.extend(list.iter().map(|r| ViewRequirement {
                    id: None,
                    name: r.name.clone(),
                    text: r.description.clone(),
                    normative: r.is_normative(),
                    scenarios: r.scenarios.clone(),
                    operation: Some(operation),
                }));
            }
            requirements.extend(delta.removed.iter().map(|r| ViewRequirement {
                id: None,
                name: r.name.clone(),
                text: r.reason.clone().unwrap_or_default(),
                normative: false,
                scenarios: Vec::new(),
                operation: Some(Operation::Removed),
            }));
            requirements.extend(delta.renamed.iter().map(|r| ViewRequirement {
                id: None,
                name: r.to.clone(),
                text: format!("Renamed from {}", r.from),
                normative: false,
                scenarios: Vec::new(),
                operation: Some(Operation::Renamed),
            }));
        }
        view.items.push(SpecItem {
            format: SpecFormat::OpenSpec,
            kind: ItemKind::ActiveChange,
            title: change
                .metadata
                .goal
                .clone()
                .unwrap_or_else(|| change.slug.clone()),
            read_only: false,
            documents,
            requirements,
            steps: change
                .artifacts
                .iter()
                .map(|artifact| ViewStep {
                    id: artifact.id.clone(),
                    state: match artifact.state {
                        ArtifactState::Done => StepState::Done,
                        ArtifactState::Skipped => StepState::Skipped,
                        ArtifactState::Ready | ArtifactState::Blocked => StepState::Pending,
                    },
                })
                .collect(),
            tasks: change.tasks.progress(),
            id: change.slug,
        });
    }
    for name in repo.list_archived()? {
        view.items.push(SpecItem {
            format: SpecFormat::OpenSpec,
            kind: ItemKind::ArchivedChange,
            title: name.clone(),
            read_only: true,
            documents: Vec::new(),
            requirements: Vec::new(),
            steps: Vec::new(),
            tasks: TaskProgress::default(),
            id: name,
        });
    }
    Ok(())
}

/// Builds the unified view of every spec layout found in the repository. This never writes
/// and never fails: anything that cannot be read safely is listed in `skipped`.
pub fn load_workspace_view(repo_root: &Path) -> SpecWorkspaceView {
    let mut view = SpecWorkspaceView {
        formats: detect_spec_formats(repo_root),
        ..SpecWorkspaceView::default()
    };
    let mut reader = Reader {
        root: repo_root,
        skipped: Vec::new(),
    };
    for format in view.formats.clone() {
        match format {
            SpecFormat::OpenSpec => {
                let before = view.items.len();
                if let Err(error) = open_spec_items(&mut reader, &mut view) {
                    view.items.truncate(before);
                    reader
                        .skipped
                        .push(format!("{OPENSPEC_DIR}: {}", reason(&error)));
                }
            }
            SpecFormat::SpecKit => spec_kit_items(&mut reader, &mut view),
            SpecFormat::Superpowers => superpowers_items(&mut reader, &mut view),
        }
    }
    view.skipped = reader.skipped;
    view
}

fn provenance(source: &str) -> String {
    format!("<!-- Imported from `{source}`. The original file is unchanged. -->\n\n")
}

/// Copies one Spec Kit feature or Superpowers document into a new OpenSpec change named after
/// it. Nothing existing is modified: the source files are only read, `openspec/` is created
/// if missing, and an existing change with the same name is an error.
pub fn import_to_openspec(
    repo_root: &Path,
    format: SpecFormat,
    item_id: &str,
    created: CalendarDate,
) -> Result<ImportReceipt, SpecError> {
    let not_found = || SpecError::ImportSourceNotFound(item_id.to_owned());
    let view = load_workspace_view(repo_root);
    let item = view
        .items
        .iter()
        .find(|item| item.format == format && item.id == item_id && item.read_only)
        .filter(|item| {
            matches!(
                item.kind,
                ItemKind::Feature | ItemKind::Design | ItemKind::Plan
            )
        })
        .ok_or_else(not_found)?;
    let slug = fsx::slugify(&item.id).ok_or_else(not_found)?;

    let read = |role: DocRole| -> Result<Option<(String, String)>, SpecError> {
        let Some(document) = item.documents.iter().find(|d| d.role == role) else {
            return Ok(None);
        };
        let text = fsx::read_text(repo_root, &repo_root.join(&document.path))?;
        Ok(text.map(|text| (document.path.clone(), text)))
    };
    let (proposal, design, tasks) = match item.kind {
        ItemKind::Feature => (
            read(DocRole::Spec)?,
            read(DocRole::Plan)?,
            read(DocRole::Tasks)?,
        ),
        ItemKind::Design => (None, read(DocRole::Design)?, None),
        _ => (None, None, read(DocRole::Plan)?),
    };

    let repo = OpenSpecRepo::init(repo_root)?;
    repo.create_change(
        &slug,
        &NewChange {
            created,
            goal: Some(item.title.clone()),
            skip_specs: false,
        },
    )?;
    let base = format!("{OPENSPEC_DIR}/changes/{slug}");
    let mut written = vec![format!("{base}/.openspec.yaml")];
    let mut needs_attention = Vec::new();

    for (file, name, source) in [
        (ChangeFile::Proposal, "proposal.md", &proposal),
        (ChangeFile::Design, "design.md", &design),
        (ChangeFile::Tasks, "tasks.md", &tasks),
    ] {
        match source {
            Some((path, text)) => {
                repo.write_change_file(&slug, file, &format!("{}{text}", provenance(path)))?;
                written.push(format!("{base}/{name}"));
            }
            None => {
                needs_attention.push(format!("{name} was not imported; write it before building"))
            }
        }
    }

    let functional: Vec<&ViewRequirement> = item
        .requirements
        .iter()
        .filter(|r| r.id.is_some())
        .collect();
    if functional.is_empty() {
        needs_attention.push(
            "no requirements were found to import; add spec deltas, or mark the change as not altering behaviour"
                .to_owned(),
        );
    } else {
        let digits = slug.bytes().take_while(u8::is_ascii_digit).count();
        let capability = slug[digits..].trim_start_matches('-');
        let capability = if capability.is_empty() {
            slug.as_str()
        } else {
            capability
        };
        let mut delta = String::from("## ADDED Requirements\n");
        for requirement in &functional {
            delta.push_str(&format!(
                "\n### Requirement: {}\n{}\n",
                requirement.name, requirement.text
            ));
        }
        repo.write_change_file(&slug, ChangeFile::SpecDelta(capability), &delta)?;
        written.push(format!("{base}/specs/{capability}/spec.md"));
        needs_attention.push(format!(
            "specs/{capability}/spec.md: give each of the {} imported requirement(s) at least one scenario",
            functional.len()
        ));
    }

    Ok(ImportReceipt {
        change: slug,
        written,
        needs_attention,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_given_when_then_is_split_into_steps() {
        let steps = inline_steps(
            "**Given** a registered user, **When** they sign in, **Then** a session starts, **And** the dashboard shows",
        );
        assert_eq!(
            steps,
            [
                Step {
                    keyword: StepKeyword::Given,
                    text: "a registered user".to_owned()
                },
                Step {
                    keyword: StepKeyword::When,
                    text: "they sign in".to_owned()
                },
                Step {
                    keyword: StepKeyword::Then,
                    text: "a session starts".to_owned()
                },
                Step {
                    keyword: StepKeyword::And,
                    text: "the dashboard shows".to_owned()
                },
            ]
        );
        assert!(inline_steps("no markers here").is_empty());
        assert!(inline_steps("**Note** only, **unterminated").is_empty());
    }

    #[test]
    fn functional_requirement_lines_are_recognised() {
        assert_eq!(
            functional_requirement("- **FR-001**: System MUST allow sign-in"),
            Some(("FR-001".to_owned(), "System MUST allow sign-in".to_owned()))
        );
        assert_eq!(
            functional_requirement("* **FR-12** Users MUST be able to reset passwords"),
            Some((
                "FR-12".to_owned(),
                "Users MUST be able to reset passwords".to_owned()
            ))
        );
        for line in [
            "- **SC-001**: 95% succeed",
            "- **Note**: text",
            "- **FR-001**:",
            "FR-001: bare",
            "- **fr-001**: lower",
        ] {
            assert_eq!(functional_requirement(line), None, "{line}");
        }
    }

    #[test]
    fn feature_directory_names_need_a_numeric_prefix() {
        for good in ["001-user-auth", "12-x", "0001-a_b"] {
            assert!(is_feature_dir(good), "{good}");
        }
        for bad in ["user-auth", "001", "001-", "-001-x", "001_user", ".001-x"] {
            assert!(!is_feature_dir(bad), "{bad}");
        }
    }
}
