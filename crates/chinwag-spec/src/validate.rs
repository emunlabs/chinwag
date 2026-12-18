// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Validation of living specs and of changes before they are archived.
//!
//! Errors block an archive. Warnings pass normal validation and fail strict validation.
//! Info never affects the result.

use serde::Serialize;

use crate::delta::DeltaIssue;
use crate::merge::{MergeError, check_delta, merge_delta};
use crate::repo::Change;
use crate::spec::{Requirement, SpecDoc, StructureIssue};

pub const MAX_REQUIREMENT_TEXT_CHARS: usize = 500;
pub const MIN_PURPOSE_CHARS: usize = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Error,
    Warning,
    Info,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Issue {
    pub level: Level,
    /// Stable machine-readable identifier, such as `requirement.no_scenario`.
    pub code: &'static str,
    /// File the issue is in, relative to the change or spec root.
    pub path: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ValidationReport {
    pub issues: Vec<Issue>,
}

impl ValidationReport {
    fn push(&mut self, level: Level, code: &'static str, path: &str, message: String) {
        self.issues.push(Issue {
            level,
            code,
            path: path.to_owned(),
            message,
        });
    }

    pub fn count(&self, level: Level) -> usize {
        self.issues
            .iter()
            .filter(|issue| issue.level == level)
            .count()
    }

    /// Normal validation passes with zero errors; strict validation also needs zero warnings.
    pub fn is_valid(&self, strict: bool) -> bool {
        self.count(Level::Error) == 0 && (!strict || self.count(Level::Warning) == 0)
    }

    pub fn codes(&self) -> Vec<&'static str> {
        self.issues.iter().map(|issue| issue.code).collect()
    }
}

fn check_requirement(
    report: &mut ValidationReport,
    path: &str,
    requirement: &Requirement,
    enforce_length: bool,
) {
    let name = &requirement.name;
    if requirement.description.trim().is_empty() {
        report.push(
            Level::Error,
            "requirement.empty",
            path,
            format!("requirement `{name}` has no description"),
        );
    } else if !requirement.is_normative() {
        report.push(
            Level::Warning,
            "requirement.not_normative",
            path,
            format!("requirement `{name}` should state its rule with SHALL or MUST"),
        );
    }
    if enforce_length && requirement.description.chars().count() > MAX_REQUIREMENT_TEXT_CHARS {
        report.push(
            Level::Warning,
            "requirement.too_long",
            path,
            format!(
                "requirement `{name}` has a description longer than {MAX_REQUIREMENT_TEXT_CHARS} characters; move detail into scenarios"
            ),
        );
    }
    if requirement.scenario_count() == 0 {
        report.push(
            Level::Error,
            "requirement.no_scenario",
            path,
            format!("requirement `{name}` needs at least one `#### Scenario:`"),
        );
    }
    for scenario in &requirement.scenarios {
        if scenario.labelled
            && scenario.has_body
            && !(scenario.has_trigger() && scenario.has_outcome())
        {
            report.push(
                Level::Warning,
                "scenario.incomplete",
                path,
                format!(
                    "scenario `{}` of `{name}` needs a WHEN or GIVEN step and a THEN step",
                    scenario.title
                ),
            );
        }
    }
}

/// Validates a living spec. `path` labels the issues.
pub fn validate_spec(path: &str, markdown: &str) -> ValidationReport {
    let spec = SpecDoc::parse(markdown);
    let mut report = ValidationReport::default();
    match spec.purpose.as_deref() {
        None => report.push(
            Level::Error,
            "spec.no_purpose",
            path,
            "the spec needs a `## Purpose` section".to_owned(),
        ),
        Some(purpose) if purpose.starts_with("TBD") || purpose.starts_with("TODO") => report.push(
            Level::Warning,
            "spec.purpose_placeholder",
            path,
            "the Purpose is still a placeholder".to_owned(),
        ),
        Some(purpose) if purpose.chars().count() < MIN_PURPOSE_CHARS => report.push(
            Level::Warning,
            "spec.purpose_brief",
            path,
            format!("the Purpose is shorter than {MIN_PURPOSE_CHARS} characters"),
        ),
        Some(_) => {}
    }
    if !spec.has_requirements_section {
        report.push(
            Level::Error,
            "spec.no_requirements_section",
            path,
            "the spec needs a `## Requirements` section".to_owned(),
        );
    } else if spec.requirements.is_empty() {
        report.push(
            Level::Error,
            "spec.no_requirements",
            path,
            "the spec lists no requirements".to_owned(),
        );
    }
    for issue in &spec.structure_issues {
        let message = match issue {
            StructureIssue::DeltaHeader(title) => {
                format!("`## {title}` belongs in a change, not in a living spec")
            }
            StructureIssue::RequirementOutsideSection(name) => {
                format!("requirement `{name}` is outside the Requirements section")
            }
            StructureIssue::DuplicateRequirement(name) => {
                format!("requirement `{name}` is defined more than once")
            }
        };
        report.push(Level::Error, "spec.structure", path, message);
    }
    for requirement in &spec.requirements {
        check_requirement(&mut report, path, requirement, true);
    }
    report
}

/// Validates a change. `current_spec` returns the living spec for a capability, if any, so
/// the change can be checked against what it would be merged into.
pub fn validate_change(
    change: &Change,
    current_spec: &dyn Fn(&str) -> Option<String>,
) -> ValidationReport {
    let mut report = ValidationReport::default();
    let metadata_path = ".openspec.yaml";

    if let Some(problem) = &change.metadata_problem {
        report.push(
            Level::Error,
            "metadata.invalid",
            metadata_path,
            format!("the change metadata cannot be read: {problem}"),
        );
    }
    for key in &change.metadata.unknown_keys {
        report.push(
            Level::Warning,
            "metadata.unknown_key",
            metadata_path,
            format!("unknown key `{key}`"),
        );
    }

    if change.files.iter().any(|file| file == "specs/spec.md") {
        report.push(
            Level::Error,
            "delta.misplaced",
            "specs/spec.md",
            "a delta must live in a capability folder, as `specs/<capability>/spec.md`".to_owned(),
        );
    }
    for path in &change.stray_delta_files {
        report.push(
            Level::Error,
            "delta.wrong_file",
            path,
            "only files named `spec.md` are merged; move these requirement sections".to_owned(),
        );
    }

    for capability_delta in &change.deltas {
        let (path, delta) = (capability_delta.path.as_str(), &capability_delta.delta);
        if !delta.has_delta_sections {
            report.push(
                Level::Error,
                "delta.no_sections",
                path,
                "no `## ADDED|MODIFIED|REMOVED|RENAMED Requirements` section found".to_owned(),
            );
        } else if delta.operation_count() == 0 {
            report.push(
                Level::Error,
                "delta.empty",
                path,
                "the requirement sections list no requirements".to_owned(),
            );
        }
        for issue in &delta.issues {
            match issue {
                DeltaIssue::UnpairedRename { line, text } => report.push(
                    Level::Error,
                    "delta.unpaired_rename",
                    path,
                    format!("line {line}: `{text}` has no matching FROM/TO line"),
                ),
                DeltaIssue::UnknownRequirementsSection { title } => report.push(
                    Level::Error,
                    "delta.unknown_section",
                    path,
                    format!("`## {title}` is not ADDED, MODIFIED, REMOVED, or RENAMED"),
                ),
                DeltaIssue::RequirementOutsideSection { name } => report.push(
                    Level::Warning,
                    "delta.requirement_outside_section",
                    path,
                    format!("requirement `{name}` is outside the operation sections and will not be applied"),
                ),
            }
        }
        for requirement in &delta.added {
            check_requirement(&mut report, path, requirement, true);
        }
        for requirement in &delta.modified {
            check_requirement(&mut report, path, requirement, false);
        }
        for removed in &delta.removed {
            if removed.reason.is_none() || removed.migration.is_none() {
                report.push(
                    Level::Warning,
                    "removed.undocumented",
                    path,
                    format!(
                        "removed requirement `{}` should give a **Reason** and a **Migration**",
                        removed.name
                    ),
                );
            }
        }

        let conflicts: Vec<MergeError> = check_delta(delta)
            .into_iter()
            .filter(|error| {
                !matches!(
                    error,
                    MergeError::UnpairedRename
                        | MergeError::UnknownSection { .. }
                        | MergeError::NoOperations
                )
            })
            .collect();
        let consistent = conflicts.is_empty();
        for conflict in conflicts {
            report.push(Level::Error, "delta.conflict", path, conflict.to_string());
        }
        if consistent && delta.operation_count() > 0 {
            let existing = current_spec(&capability_delta.capability);
            match merge_delta(
                &capability_delta.capability,
                &change.slug,
                existing.as_deref(),
                delta,
            ) {
                Ok(_) => {}
                Err(error @ MergeError::ModifiedDropsScenario { .. }) => {
                    report.push(
                        Level::Error,
                        "delta.drops_scenario",
                        path,
                        error.to_string(),
                    );
                }
                Err(error) => report.push(
                    Level::Info,
                    "delta.merge_blocked",
                    path,
                    format!("archiving would stop here: {error}"),
                ),
            }
        }
    }

    let has_spec_files = change.files.iter().any(|file| file.starts_with("specs/"));
    if change.metadata.skip_specs && has_spec_files {
        report.push(
            Level::Error,
            "metadata.skip_specs_conflict",
            metadata_path,
            "`skip_specs: true` is set but the change has files under `specs/`".to_owned(),
        );
    }
    if change.deltas.is_empty() {
        if change.metadata.skip_specs {
            if !has_spec_files {
                report.push(
                    Level::Info,
                    "change.specs_skipped",
                    metadata_path,
                    "no spec deltas; the change is marked as not altering behaviour".to_owned(),
                );
            }
        } else {
            report.push(
                Level::Error,
                "change.no_deltas",
                "specs",
                "the change has no spec deltas; add one or set `skip_specs: true` if behaviour is unchanged"
                    .to_owned(),
            );
        }
    }

    if change.tasks_markdown.is_some() && change.tasks.progress().total == 0 {
        report.push(
            Level::Warning,
            "tasks.no_checkboxes",
            "tasks.md",
            "no `- [ ]` items found, so progress cannot be tracked".to_owned(),
        );
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_SPEC: &str = "# Auth Specification\n\n## Purpose\nLets people sign in and stay signed in across visits to the product.\n\n## Requirements\n\n### Requirement: User login\nThe system SHALL let a registered user sign in.\n\n#### Scenario: Valid credentials\n- **WHEN** valid credentials are submitted\n- **THEN** a session starts\n";

    #[test]
    fn well_formed_spec_is_valid_in_strict_mode() {
        let report = validate_spec("specs/auth/spec.md", GOOD_SPEC);
        assert_eq!(report.issues, []);
        assert!(report.is_valid(true));
    }

    #[test]
    fn spec_errors_are_reported_with_codes() {
        let report = validate_spec(
            "s",
            "# T\n\n## Requirements\n\n### Requirement: Empty\n\n### Requirement: No scenario\nThe system SHALL act.\n",
        );
        assert_eq!(
            report.codes(),
            [
                "spec.no_purpose",
                "requirement.empty",
                "requirement.no_scenario",
                "requirement.no_scenario"
            ]
        );
        assert!(!report.is_valid(false));

        assert_eq!(
            validate_spec("s", "# T\n\n## Purpose\nAbout.\n").codes(),
            ["spec.purpose_brief", "spec.no_requirements_section"]
        );
        assert_eq!(
            validate_spec("s", "# T\n\n## Purpose\nLong enough purpose text to clear the minimum length rule.\n\n## Requirements\n").codes(),
            ["spec.no_requirements"]
        );
    }

    #[test]
    fn spec_warnings_pass_normal_and_fail_strict() {
        let long = "x".repeat(MAX_REQUIREMENT_TEXT_CHARS + 1);
        let spec = format!(
            "# T\n\n## Purpose\nTBD - created by archiving change x. Update Purpose after archive.\n\n## Requirements\n\n### Requirement: Soft\nThe system should act. {long}\n\n#### Scenario: Only then\n- **THEN** something\n"
        );
        let report = validate_spec("s", &spec);
        assert_eq!(
            report.codes(),
            [
                "spec.purpose_placeholder",
                "requirement.not_normative",
                "requirement.too_long",
                "scenario.incomplete"
            ]
        );
        assert!(report.is_valid(false));
        assert!(!report.is_valid(true));
    }

    #[test]
    fn requirement_text_at_the_limit_is_accepted() {
        let text = format!(
            "The system SHALL {}",
            "x".repeat(MAX_REQUIREMENT_TEXT_CHARS - 17)
        );
        assert_eq!(text.chars().count(), MAX_REQUIREMENT_TEXT_CHARS);
        let spec = format!(
            "# T\n\n## Purpose\nLong enough purpose text to clear the minimum length rule.\n\n## Requirements\n\n### Requirement: Edge\n{text}\n\n#### Scenario: S\n- **WHEN** a\n- **THEN** b\n"
        );
        assert_eq!(validate_spec("s", &spec).issues, []);
    }

    #[test]
    fn structure_issues_are_errors() {
        let report = validate_spec(
            "s",
            "# T\n\n## Purpose\nLong enough purpose text to clear the minimum length rule.\n\n## ADDED Requirements\n\n## Requirements\n\n### Requirement: A\nThe system SHALL a.\n\n#### Scenario: S\n- **WHEN** a\n- **THEN** b\n",
        );
        assert_eq!(report.codes(), ["spec.structure"]);
    }
}
