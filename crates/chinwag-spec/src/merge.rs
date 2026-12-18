// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Pure merge of one change delta into one living spec.
//!
//! Operations apply in the order RENAMED, REMOVED, MODIFIED, ADDED. An operation whose
//! effect is already present (the rename target exists and the source is gone, the removed
//! requirement is absent, the added block is already there verbatim) is a no-op, so merging
//! the same delta twice yields the same text. That makes an interrupted archive safe to retry.

use serde::Serialize;
use thiserror::Error;

use crate::delta::{DeltaIssue, DeltaSpec};
use crate::markdown::{fold_name, normalize};
use crate::spec::{Block, Requirement, SpecDoc, SpecLayout, StructureIssue};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct MergeCounts {
    pub added: usize,
    pub modified: usize,
    pub removed: usize,
    pub renamed: usize,
}

impl MergeCounts {
    pub fn total(self) -> usize {
        self.added + self.modified + self.removed + self.renamed
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MergeOutcome {
    /// Full text of the spec after the merge.
    pub content: String,
    /// `true` when the capability had no spec before this change.
    pub created: bool,
    pub counts: MergeCounts,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum MergeError {
    #[error("the RENAMED section has a FROM or TO line without its pair")]
    UnpairedRename,
    #[error("requirements are listed under the unrecognised section `{title}`")]
    UnknownSection { title: String },
    #[error("`{name}` is listed more than once under {section}")]
    Duplicate { section: &'static str, name: String },
    #[error("`{name}` appears under both {first} and {second}")]
    Conflict {
        name: String,
        first: &'static str,
        second: &'static str,
    },
    #[error("MODIFIED must use the new name `{to}` for the renamed requirement `{from}`")]
    ModifiedUsesOldName { from: String, to: String },
    #[error("the delta contains no operations")]
    NoOperations,
    #[error("{operation} cannot apply to a capability that has no spec yet")]
    NewSpecOperation { operation: &'static str },
    #[error("the existing spec is malformed: {detail}")]
    TargetStructure { detail: String },
    #[error("RENAMED source `{name}` does not exist")]
    RenameSourceMissing { name: String },
    #[error("RENAMED target `{name}` already exists")]
    RenameTargetExists { name: String },
    #[error("MODIFIED requirement `{name}` does not exist")]
    ModifiedMissing { name: String },
    #[error("MODIFIED requirement `{name}` drops the existing scenario `{scenario}`")]
    ModifiedDropsScenario { name: String, scenario: String },
    #[error("ADDED requirement `{name}` already exists with different content")]
    AddedExists { name: String },
    #[error("`{name}` differs from the existing requirement `{existing}` only by case or spacing")]
    NearMiss { name: String, existing: String },
    #[error("the merge would leave the capability without any requirements")]
    WouldEmpty,
}

/// Placeholder Purpose for a capability created by a delta that does not carry one.
pub fn purpose_placeholder(change: &str) -> String {
    format!("TBD - created by archiving change {change}. Update Purpose after archive.")
}

fn first_duplicate<'a>(names: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let mut seen: Vec<&str> = Vec::new();
    for name in names {
        if seen.contains(&name) {
            return Some(name);
        }
        seen.push(name);
    }
    None
}

/// Every way the delta contradicts itself, independent of the spec it targets.
pub fn check_delta(delta: &DeltaSpec) -> Vec<MergeError> {
    let mut errors = Vec::new();
    for issue in &delta.issues {
        match issue {
            DeltaIssue::UnpairedRename { .. } => {
                if !errors.contains(&MergeError::UnpairedRename) {
                    errors.push(MergeError::UnpairedRename);
                }
            }
            DeltaIssue::UnknownRequirementsSection { title } => {
                errors.push(MergeError::UnknownSection {
                    title: title.clone(),
                });
            }
            DeltaIssue::RequirementOutsideSection { .. } => {}
        }
    }

    let added = || delta.added.iter().map(|r| r.name.as_str());
    let modified = || delta.modified.iter().map(|r| r.name.as_str());
    let removed = || delta.removed.iter().map(|r| r.name.as_str());
    let sections: [(&'static str, Option<&str>); 5] = [
        ("ADDED", first_duplicate(added())),
        ("MODIFIED", first_duplicate(modified())),
        ("REMOVED", first_duplicate(removed())),
        (
            "RENAMED",
            first_duplicate(delta.renamed.iter().map(|r| r.from.as_str())),
        ),
        (
            "RENAMED",
            first_duplicate(delta.renamed.iter().map(|r| r.to.as_str())),
        ),
    ];
    for (section, duplicate) in sections {
        if let Some(name) = duplicate {
            errors.push(MergeError::Duplicate {
                section,
                name: name.to_owned(),
            });
        }
    }

    let conflict = |name: &str, first, second| MergeError::Conflict {
        name: name.to_owned(),
        first,
        second,
    };
    for rename in &delta.renamed {
        if removed().any(|name| fold_name(name) == fold_name(&rename.from)) {
            errors.push(conflict(&rename.from, "RENAMED", "REMOVED"));
        }
        if modified().any(|name| name == rename.from) {
            errors.push(MergeError::ModifiedUsesOldName {
                from: rename.from.clone(),
                to: rename.to.clone(),
            });
        }
        if added().any(|name| name == rename.to) {
            errors.push(conflict(&rename.to, "ADDED", "RENAMED"));
        }
    }
    for name in modified() {
        if removed().any(|other| other == name) {
            errors.push(conflict(name, "MODIFIED", "REMOVED"));
        }
        if added().any(|other| other == name) {
            errors.push(conflict(name, "MODIFIED", "ADDED"));
        }
    }
    for name in added() {
        if removed().any(|other| other == name) {
            errors.push(conflict(name, "ADDED", "REMOVED"));
        }
    }
    if errors.is_empty() && delta.operation_count() == 0 {
        errors.push(MergeError::NoOperations);
    }
    errors
}

fn near_miss(blocks: &[Block], name: &str, ignore: Option<&str>) -> Option<String> {
    let folded = fold_name(name);
    blocks
        .iter()
        .find(|block| {
            block.name != name
                && Some(block.name.as_str()) != ignore
                && fold_name(&block.name) == folded
        })
        .map(|block| block.name.clone())
}

fn position(blocks: &[Block], name: &str) -> Option<usize> {
    blocks.iter().position(|block| block.name == name)
}

/// The first existing scenario title that `replacement` no longer carries as often.
fn dropped_scenario(current: &Requirement, replacement: &Requirement) -> Option<String> {
    let count = |requirement: &Requirement, title: &str| {
        requirement
            .scenarios
            .iter()
            .filter(|s| s.title == title)
            .count()
    };
    current
        .scenarios
        .iter()
        .find(|scenario| count(replacement, &scenario.title) < count(current, &scenario.title))
        .map(|scenario| scenario.title.clone())
}

/// Merges `delta` into the spec for `capability`. `existing` is the current `spec.md`, or
/// `None` when the change introduces the capability. `change` names the change in the
/// placeholder Purpose of a newly created spec.
pub fn merge_delta(
    capability: &str,
    change: &str,
    existing: Option<&str>,
    delta: &DeltaSpec,
) -> Result<MergeOutcome, MergeError> {
    if let Some(error) = check_delta(delta).into_iter().next() {
        return Err(error);
    }
    let mut warnings: Vec<String> = delta
        .issues
        .iter()
        .filter_map(|issue| match issue {
            DeltaIssue::RequirementOutsideSection { name } => Some(format!(
                "requirement `{name}` is outside the ADDED, MODIFIED, REMOVED, and RENAMED sections and was not applied"
            )),
            _ => None,
        })
        .collect();
    let mut counts = MergeCounts::default();

    let (mut layout, crlf) = match existing {
        Some(text) => {
            let normalized = normalize(text);
            let issues = SpecDoc::parse(&normalized).structure_issues;
            if let Some(issue) = issues.first() {
                let detail = match issue {
                    StructureIssue::DeltaHeader(title) => {
                        format!("it contains the change heading `{title}`")
                    }
                    StructureIssue::RequirementOutsideSection(name) => {
                        format!("requirement `{name}` is outside the Requirements section")
                    }
                    StructureIssue::DuplicateRequirement(name) => {
                        format!("requirement `{name}` is defined more than once")
                    }
                };
                return Err(MergeError::TargetStructure { detail });
            }
            (SpecLayout::parse(&normalized), text.contains("\r\n"))
        }
        None => {
            if !delta.modified.is_empty() {
                return Err(MergeError::NewSpecOperation {
                    operation: "MODIFIED",
                });
            }
            if !delta.renamed.is_empty() {
                return Err(MergeError::NewSpecOperation {
                    operation: "RENAMED",
                });
            }
            if !delta.removed.is_empty() {
                warnings.push(format!(
                    "{} REMOVED requirement(s) ignored for a new spec",
                    delta.removed.len()
                ));
            }
            let purpose = delta.purpose.clone().unwrap_or_else(|| {
                warnings.push("the new spec has a placeholder Purpose to fill in".to_owned());
                purpose_placeholder(change)
            });
            let skeleton = format!(
                "# {capability} Specification\n\n## Purpose\n{purpose}\n\n## Requirements\n"
            );
            (SpecLayout::parse(&skeleton), false)
        }
    };
    let blocks = &mut layout.blocks;

    if existing.is_some() {
        for rename in &delta.renamed {
            let target_exists = position(blocks, &rename.to).is_some();
            let Some(index) = position(blocks, &rename.from) else {
                if let Some(other) = near_miss(blocks, &rename.from, None) {
                    return Err(MergeError::NearMiss {
                        name: rename.from.clone(),
                        existing: other,
                    });
                }
                if target_exists {
                    continue;
                }
                return Err(MergeError::RenameSourceMissing {
                    name: rename.from.clone(),
                });
            };
            if target_exists {
                return Err(MergeError::RenameTargetExists {
                    name: rename.to.clone(),
                });
            }
            if let Some(other) = near_miss(blocks, &rename.to, Some(&rename.from)) {
                return Err(MergeError::NearMiss {
                    name: rename.to.clone(),
                    existing: other,
                });
            }
            let block = &mut blocks[index];
            let body = block.raw.split_once('\n').map_or("", |(_, body)| body);
            block.raw = format!("### Requirement: {}\n{body}", rename.to)
                .trim_end()
                .to_owned();
            block.name = rename.to.clone();
            counts.renamed += 1;
        }

        for removed in &delta.removed {
            match position(blocks, &removed.name) {
                Some(index) => {
                    blocks.remove(index);
                    counts.removed += 1;
                }
                None => {
                    if let Some(other) = near_miss(blocks, &removed.name, None) {
                        return Err(MergeError::NearMiss {
                            name: removed.name.clone(),
                            existing: other,
                        });
                    }
                    warnings.push(format!(
                        "REMOVED requirement `{}` is not in the spec; treating it as already removed",
                        removed.name
                    ));
                }
            }
        }

        for modified in &delta.modified {
            let Some(index) = position(blocks, &modified.name) else {
                return Err(MergeError::ModifiedMissing {
                    name: modified.name.clone(),
                });
            };
            let current = Requirement::parse_block(&blocks[index].raw);
            if let Some(scenario) = dropped_scenario(&current, modified) {
                return Err(MergeError::ModifiedDropsScenario {
                    name: modified.name.clone(),
                    scenario,
                });
            }
            if blocks[index].raw.trim() != modified.raw.trim() {
                blocks[index].raw = modified.raw.clone();
                counts.modified += 1;
            }
        }
    }

    for added in &delta.added {
        if let Some(index) = position(blocks, &added.name) {
            if blocks[index].raw.trim() == added.raw.trim() {
                continue;
            }
            return Err(MergeError::AddedExists {
                name: added.name.clone(),
            });
        }
        if let Some(other) = near_miss(blocks, &added.name, None) {
            return Err(MergeError::NearMiss {
                name: added.name.clone(),
                existing: other,
            });
        }
        blocks.push(Block {
            name: added.name.clone(),
            raw: added.raw.clone(),
        });
        counts.added += 1;
    }

    if blocks.is_empty() {
        return Err(MergeError::WouldEmpty);
    }
    let rendered = layout.render();
    Ok(MergeOutcome {
        content: if crlf {
            rendered.replace('\n', "\r\n")
        } else {
            rendered
        },
        created: existing.is_none(),
        counts,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "# Auth Specification\n\n## Purpose\nLets people sign in and stay signed in across visits to the product.\n\n## Glossary\nSession: a signed-in visit.\n\n## Requirements\n\n### Requirement: User login\nThe system SHALL let a registered user sign in.\n\n#### Scenario: Valid credentials\n- **WHEN** valid credentials are submitted\n- **THEN** a session starts\n\n### Requirement: Session expiry\nSessions MUST expire after inactivity.\n\n#### Scenario: Idle session\n- **WHEN** the session is idle\n- **THEN** the user signs in again\n\n### Requirement: Legacy tokens\nThe system SHALL accept legacy tokens.\n\n#### Scenario: Legacy token\n- **WHEN** a legacy token is presented\n- **THEN** it is accepted\n\n## Appendix\nHistory notes.\n";

    fn merge(delta: &str) -> Result<MergeOutcome, MergeError> {
        merge_delta("auth", "add-sso", Some(BASE), &DeltaSpec::parse(delta))
    }

    fn names(content: &str) -> Vec<String> {
        SpecDoc::parse(content)
            .requirements
            .into_iter()
            .map(|r| r.name)
            .collect()
    }

    const FULL_DELTA: &str = "## ADDED Requirements\n\n### Requirement: Single sign-on\nThe system SHALL support single sign-on.\n\n#### Scenario: SSO redirect\n- **WHEN** the user chooses SSO\n- **THEN** they are redirected to their identity provider\n\n## MODIFIED Requirements\n\n### Requirement: Session expiry\nSessions MUST expire after 30 minutes of inactivity.\n\n#### Scenario: Idle session\n- **WHEN** the session is idle for 30 minutes\n- **THEN** the user signs in again\n\n#### Scenario: Active session\n- **WHEN** the user is active\n- **THEN** the session stays open\n\n## REMOVED Requirements\n\n### Requirement: Legacy tokens\n**Reason**: Replaced by SSO\n**Migration**: Re-authenticate\n\n## RENAMED Requirements\n\n- FROM: `### Requirement: User login`\n- TO: `### Requirement: Account sign-in`\n";

    #[test]
    fn applies_all_operations_and_preserves_surrounding_text() {
        let outcome = merge(FULL_DELTA).unwrap();
        assert_eq!(
            outcome.counts,
            MergeCounts {
                added: 1,
                modified: 1,
                removed: 1,
                renamed: 1
            }
        );
        assert!(!outcome.created);
        assert_eq!(
            outcome.content,
            "# Auth Specification\n\n## Purpose\nLets people sign in and stay signed in across visits to the product.\n\n## Glossary\nSession: a signed-in visit.\n\n## Requirements\n\n### Requirement: Account sign-in\nThe system SHALL let a registered user sign in.\n\n#### Scenario: Valid credentials\n- **WHEN** valid credentials are submitted\n- **THEN** a session starts\n\n### Requirement: Session expiry\nSessions MUST expire after 30 minutes of inactivity.\n\n#### Scenario: Idle session\n- **WHEN** the session is idle for 30 minutes\n- **THEN** the user signs in again\n\n#### Scenario: Active session\n- **WHEN** the user is active\n- **THEN** the session stays open\n\n### Requirement: Single sign-on\nThe system SHALL support single sign-on.\n\n#### Scenario: SSO redirect\n- **WHEN** the user chooses SSO\n- **THEN** they are redirected to their identity provider\n\n## Appendix\nHistory notes.\n"
        );
    }

    #[test]
    fn merging_twice_is_a_no_op() {
        let first = merge(FULL_DELTA).unwrap();
        let second = merge_delta(
            "auth",
            "add-sso",
            Some(&first.content),
            &DeltaSpec::parse(FULL_DELTA),
        )
        .unwrap();
        assert_eq!(second.content, first.content);
        assert_eq!(second.counts, MergeCounts::default());
    }

    #[test]
    fn merge_is_deterministic() {
        assert_eq!(merge(FULL_DELTA).unwrap(), merge(FULL_DELTA).unwrap());
    }

    #[test]
    fn new_capability_gets_a_skeleton_with_the_delta_purpose() {
        let delta = DeltaSpec::parse(
            "## Purpose\n\nLets users take their data out of the product in a portable format.\n\n## ADDED Requirements\n\n### Requirement: Export\nThe system SHALL export CSV.\n\n#### Scenario: Export\n- **WHEN** export is chosen\n- **THEN** a file downloads\n",
        );
        let outcome = merge_delta("data/export", "add-export", None, &delta).unwrap();
        assert!(outcome.created);
        assert_eq!(outcome.counts.added, 1);
        assert_eq!(
            outcome.content,
            "# data/export Specification\n\n## Purpose\nLets users take their data out of the product in a portable format.\n\n## Requirements\n\n### Requirement: Export\nThe system SHALL export CSV.\n\n#### Scenario: Export\n- **WHEN** export is chosen\n- **THEN** a file downloads\n"
        );
    }

    #[test]
    fn new_capability_without_purpose_gets_the_placeholder() {
        let delta = DeltaSpec::parse(
            "## ADDED Requirements\n\n### Requirement: Export\nThe system SHALL export CSV.\n\n## REMOVED Requirements\n\n### Requirement: Nothing\n",
        );
        let outcome = merge_delta("export", "add-export", None, &delta).unwrap();
        assert!(outcome.content.contains(
            "## Purpose\nTBD - created by archiving change add-export. Update Purpose after archive.\n"
        ));
        assert_eq!(outcome.warnings.len(), 2);
    }

    #[test]
    fn new_capability_refuses_modified_and_renamed() {
        let modified = DeltaSpec::parse(
            "## MODIFIED Requirements\n\n### Requirement: X\nThe system SHALL x.\n",
        );
        assert_eq!(
            merge_delta("c", "s", None, &modified),
            Err(MergeError::NewSpecOperation {
                operation: "MODIFIED"
            })
        );
        let renamed = DeltaSpec::parse(
            "## RENAMED Requirements\n- FROM: `### Requirement: A`\n- TO: `### Requirement: B`\n",
        );
        assert_eq!(
            merge_delta("c", "s", None, &renamed),
            Err(MergeError::NewSpecOperation {
                operation: "RENAMED"
            })
        );
    }

    #[test]
    fn modified_then_renamed_requirement_uses_the_new_name() {
        let outcome = merge(
            "## MODIFIED Requirements\n\n### Requirement: Account sign-in\nThe system SHALL let a registered user sign in with a passkey.\n\n#### Scenario: Valid credentials\n- **WHEN** a passkey is presented\n- **THEN** a session starts\n\n## RENAMED Requirements\n- FROM: `### Requirement: User login`\n- TO: `### Requirement: Account sign-in`\n",
        )
        .unwrap();
        assert_eq!(
            names(&outcome.content),
            ["Account sign-in", "Session expiry", "Legacy tokens"]
        );
        assert!(outcome.content.contains("with a passkey"));
        assert_eq!((outcome.counts.renamed, outcome.counts.modified), (1, 1));
    }

    #[test]
    fn target_errors_are_specific() {
        let cases: [(&str, MergeError); 8] = [
            (
                "## MODIFIED Requirements\n\n### Requirement: Missing\nThe system SHALL x.\n",
                MergeError::ModifiedMissing {
                    name: "Missing".to_owned(),
                },
            ),
            (
                "## MODIFIED Requirements\n\n### Requirement: Session expiry\nSessions MUST expire.\n\n#### Scenario: Different\n- **WHEN** a\n- **THEN** b\n",
                MergeError::ModifiedDropsScenario {
                    name: "Session expiry".to_owned(),
                    scenario: "Idle session".to_owned(),
                },
            ),
            (
                "## ADDED Requirements\n\n### Requirement: User login\nThe system SHALL do something else.\n",
                MergeError::AddedExists {
                    name: "User login".to_owned(),
                },
            ),
            (
                "## ADDED Requirements\n\n### Requirement: user  LOGIN\nThe system SHALL x.\n",
                MergeError::NearMiss {
                    name: "user  LOGIN".to_owned(),
                    existing: "User login".to_owned(),
                },
            ),
            (
                "## RENAMED Requirements\n- FROM: `### Requirement: Nope`\n- TO: `### Requirement: Other`\n",
                MergeError::RenameSourceMissing {
                    name: "Nope".to_owned(),
                },
            ),
            (
                "## RENAMED Requirements\n- FROM: `### Requirement: User login`\n- TO: `### Requirement: Session expiry`\n",
                MergeError::RenameTargetExists {
                    name: "Session expiry".to_owned(),
                },
            ),
            (
                "## REMOVED Requirements\n\n### Requirement: legacy TOKENS\n",
                MergeError::NearMiss {
                    name: "legacy TOKENS".to_owned(),
                    existing: "Legacy tokens".to_owned(),
                },
            ),
            (
                "## REMOVED Requirements\n\n### Requirement: User login\n### Requirement: Session expiry\n### Requirement: Legacy tokens\n",
                MergeError::WouldEmpty,
            ),
        ];
        for (delta, expected) in cases {
            assert_eq!(merge(delta), Err(expected), "{delta}");
        }
    }

    #[test]
    fn removing_an_absent_requirement_warns_and_continues() {
        let outcome = merge(
            "## REMOVED Requirements\n\n### Requirement: Never existed\n### Requirement: Legacy tokens\n",
        )
        .unwrap();
        assert_eq!(outcome.counts.removed, 1);
        assert_eq!(outcome.warnings.len(), 1);
        assert_eq!(names(&outcome.content), ["User login", "Session expiry"]);
    }

    #[test]
    fn self_contradicting_deltas_are_refused_before_touching_the_spec() {
        let cases: [(&str, MergeError); 9] = [
            (
                "## ADDED Requirements\n\n### Requirement: A\nx SHALL\n\n### Requirement: A\ny SHALL\n",
                MergeError::Duplicate {
                    section: "ADDED",
                    name: "A".to_owned(),
                },
            ),
            (
                "## REMOVED Requirements\n### Requirement: A\n### Requirement: A\n",
                MergeError::Duplicate {
                    section: "REMOVED",
                    name: "A".to_owned(),
                },
            ),
            (
                "## RENAMED Requirements\n- FROM: `### Requirement: A`\n- TO: `### Requirement: B`\n- FROM: `### Requirement: C`\n- TO: `### Requirement: B`\n",
                MergeError::Duplicate {
                    section: "RENAMED",
                    name: "B".to_owned(),
                },
            ),
            (
                "## ADDED Requirements\n\n### Requirement: A\nx\n\n## REMOVED Requirements\n### Requirement: A\n",
                MergeError::Conflict {
                    name: "A".to_owned(),
                    first: "ADDED",
                    second: "REMOVED",
                },
            ),
            (
                "## MODIFIED Requirements\n\n### Requirement: A\nx\n\n## REMOVED Requirements\n### Requirement: A\n",
                MergeError::Conflict {
                    name: "A".to_owned(),
                    first: "MODIFIED",
                    second: "REMOVED",
                },
            ),
            (
                "## MODIFIED Requirements\n\n### Requirement: User login\nx\n\n## RENAMED Requirements\n- FROM: `### Requirement: User login`\n- TO: `### Requirement: Sign-in`\n",
                MergeError::ModifiedUsesOldName {
                    from: "User login".to_owned(),
                    to: "Sign-in".to_owned(),
                },
            ),
            (
                "## RENAMED Requirements\n- FROM: `### Requirement: User login`\n",
                MergeError::UnpairedRename,
            ),
            (
                "## CHANGED Requirements\n\n### Requirement: A\nx\n",
                MergeError::UnknownSection {
                    title: "CHANGED Requirements".to_owned(),
                },
            ),
            (
                "## ADDED Requirements\n\nNothing listed.\n",
                MergeError::NoOperations,
            ),
        ];
        for (delta, expected) in cases {
            assert_eq!(merge(delta), Err(expected), "{delta}");
        }
    }

    #[test]
    fn malformed_target_spec_is_refused() {
        let broken = "# T\n\n## Requirements\n\n### Requirement: A\nx\n\n### Requirement: A\ny\n";
        let delta =
            DeltaSpec::parse("## ADDED Requirements\n\n### Requirement: B\nThe system SHALL b.\n");
        assert!(matches!(
            merge_delta("c", "s", Some(broken), &delta),
            Err(MergeError::TargetStructure { .. })
        ));
    }

    #[test]
    fn crlf_specs_keep_their_line_endings() {
        let crlf = BASE.replace('\n', "\r\n");
        let delta = DeltaSpec::parse(
            "## ADDED Requirements\n\n### Requirement: New\nThe system SHALL be new.\n\n#### Scenario: S\n- **WHEN** a\n- **THEN** b\n",
        );
        let outcome = merge_delta("auth", "s", Some(&crlf), &delta).unwrap();
        assert!(outcome.content.contains("### Requirement: New\r\n"));
        assert!(!outcome.content.replace("\r\n", "").contains('\n'));
    }

    #[test]
    fn spec_without_requirements_section_gains_one() {
        let delta =
            DeltaSpec::parse("## ADDED Requirements\n\n### Requirement: B\nThe system SHALL b.\n");
        let outcome = merge_delta("c", "s", Some("# T\n\n## Purpose\nP.\n"), &delta).unwrap();
        assert_eq!(
            outcome.content,
            "# T\n\n## Purpose\nP.\n\n## Requirements\n\n### Requirement: B\nThe system SHALL b.\n"
        );
    }
}
