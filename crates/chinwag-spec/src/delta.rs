// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Change deltas (`openspec/changes/<slug>/specs/<capability>/spec.md`): the `ADDED`,
//! `MODIFIED`, `REMOVED`, and `RENAMED` requirement sections a change proposes.

use serde::Serialize;

use crate::markdown::{fence_mask, fold_name, normalize, requirement_header, section_header};
use crate::spec::{Requirement, blocks_in, delta_operation, purpose_of};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RemovedRequirement {
    pub name: String,
    pub reason: Option<String>,
    pub migration: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Rename {
    pub from: String,
    pub to: String,
}

/// A defect found while reading a delta file. The first two block a merge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum DeltaIssue {
    /// A `FROM:` or `TO:` line in a RENAMED section without its counterpart.
    UnpairedRename { line: usize, text: String },
    /// Requirements under a `## … Requirements` heading that is not one of the four operations.
    UnknownRequirementsSection { title: String },
    /// A requirement above the first section or under an unrelated heading; it is not applied.
    RequirementOutsideSection { name: String },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DeltaSpec {
    /// `## Purpose` body, used only when the change introduces the capability.
    pub purpose: Option<String>,
    pub added: Vec<Requirement>,
    pub modified: Vec<Requirement>,
    pub removed: Vec<RemovedRequirement>,
    pub renamed: Vec<Rename>,
    /// `true` when at least one operation heading is present, even if it lists nothing.
    pub has_delta_sections: bool,
    pub issues: Vec<DeltaIssue>,
}

impl DeltaSpec {
    pub fn parse(markdown: &str) -> Self {
        let normalized = normalize(markdown);
        let lines: Vec<&str> = normalized.split('\n').collect();
        let mask = fence_mask(&lines);
        let mut delta = Self {
            purpose: purpose_of(&lines, &mask),
            ..Self::default()
        };

        let mut starts: Vec<usize> = (0..lines.len())
            .filter(|&i| !mask[i] && section_header(lines[i]).is_some())
            .collect();
        let first = starts.first().copied().unwrap_or(lines.len());
        delta.note_outside(&lines[..first], &mask[..first]);
        starts.push(lines.len());

        for window in starts.windows(2) {
            let (start, end) = (window[0], window[1]);
            let title = section_header(lines[start]).unwrap_or_default();
            let (body, body_mask) = (&lines[start + 1..end], &mask[start + 1..end]);
            match delta_operation(title) {
                Some("ADDED") => {
                    delta.has_delta_sections = true;
                    delta.added.extend(requirements(body, body_mask));
                }
                Some("MODIFIED") => {
                    delta.has_delta_sections = true;
                    delta.modified.extend(requirements(body, body_mask));
                }
                Some("REMOVED") => {
                    delta.has_delta_sections = true;
                    delta.removed.extend(removed(body, body_mask));
                }
                Some(_) => {
                    delta.has_delta_sections = true;
                    delta.read_renames(body, body_mask, start + 2);
                }
                None => {
                    let folded = fold_name(title);
                    let looks_like_operation =
                        folded.ends_with("requirements") || folded.ends_with("requirement");
                    let (_, blocks) = blocks_in(body, body_mask);
                    if looks_like_operation && !blocks.is_empty() {
                        delta.issues.push(DeltaIssue::UnknownRequirementsSection {
                            title: title.to_owned(),
                        });
                    } else {
                        delta.note_outside(body, body_mask);
                    }
                }
            }
        }
        delta
    }

    fn note_outside(&mut self, lines: &[&str], mask: &[bool]) {
        let (_, blocks) = blocks_in(lines, mask);
        self.issues.extend(
            blocks
                .into_iter()
                .map(|block| DeltaIssue::RequirementOutsideSection { name: block.name }),
        );
    }

    fn read_renames(&mut self, lines: &[&str], mask: &[bool], first_line_number: usize) {
        let mut pending: Option<(usize, &str, &str)> = None;
        let unpaired = |line: usize, text: &str| DeltaIssue::UnpairedRename {
            line,
            text: text.trim().to_owned(),
        };
        for (offset, line) in lines.iter().enumerate() {
            if mask[offset] {
                continue;
            }
            let number = first_line_number + offset;
            if let Some(from) = rename_target(line, "FROM:") {
                if let Some((stale_number, stale_line, _)) = pending.replace((number, line, from)) {
                    self.issues.push(unpaired(stale_number, stale_line));
                }
            } else if let Some(to) = rename_target(line, "TO:") {
                match pending.take() {
                    Some((_, _, from)) => self.renamed.push(Rename {
                        from: from.to_owned(),
                        to: to.to_owned(),
                    }),
                    None => self.issues.push(unpaired(number, line)),
                }
            }
        }
        if let Some((number, line, _)) = pending {
            self.issues.push(unpaired(number, line));
        }
    }

    pub fn operation_count(&self) -> usize {
        self.added.len() + self.modified.len() + self.removed.len() + self.renamed.len()
    }
}

fn requirements(lines: &[&str], mask: &[bool]) -> Vec<Requirement> {
    let (_, blocks) = blocks_in(lines, mask);
    blocks
        .iter()
        .map(|block| Requirement::parse_block(&block.raw))
        .collect()
}

/// Removed names come as `### Requirement: <name>` headers, optionally followed by
/// `**Reason**:` / `**Migration**:` lines, or as bullets quoting the header.
fn removed(lines: &[&str], mask: &[bool]) -> Vec<RemovedRequirement> {
    let mut out: Vec<RemovedRequirement> = Vec::new();
    let mut in_block = false;
    for (line, fenced) in lines.iter().zip(mask) {
        if *fenced {
            continue;
        }
        if let Some(name) = requirement_header(line) {
            out.push(RemovedRequirement {
                name: name.to_owned(),
                reason: None,
                migration: None,
            });
            in_block = true;
        } else if let Some(name) = bullet_requirement(line) {
            out.push(RemovedRequirement {
                name: name.to_owned(),
                reason: None,
                migration: None,
            });
            in_block = false;
        } else if in_block && let Some(current) = out.last_mut() {
            if let Some(reason) = labelled(line, "Reason") {
                current.reason.get_or_insert(reason);
            } else if let Some(migration) = labelled(line, "Migration") {
                current.migration.get_or_insert(migration);
            }
        }
    }
    out
}

/// `- ### Requirement: name`, with optional backticks around the quoted header.
fn bullet_requirement(line: &str) -> Option<&str> {
    let rest = line.trim_start().strip_prefix(['-', '*', '+'])?.trim();
    let rest = rest.strip_prefix('`').unwrap_or(rest);
    requirement_header(rest.strip_suffix('`').unwrap_or(rest).trim_end())
}

/// `FROM: ### Requirement: name` (or `TO:`), with an optional bullet and backticks.
fn rename_target<'a>(line: &'a str, label: &str) -> Option<&'a str> {
    let mut rest = line.trim();
    if let Some(after_bullet) = rest.strip_prefix(['-', '*', '+']) {
        rest = after_bullet.trim_start();
    }
    let rest = rest.strip_prefix(label)?.trim();
    let rest = rest.strip_prefix('`').unwrap_or(rest);
    requirement_header(rest.strip_suffix('`').unwrap_or(rest).trim_end())
}

/// Text after `**Label**:` or `**Label:**`.
fn labelled(line: &str, label: &str) -> Option<String> {
    let rest = line.trim().strip_prefix("**")?.strip_prefix(label)?;
    let rest = rest
        .strip_prefix("**:")
        .or_else(|| rest.strip_prefix(":**"))
        .or_else(|| rest.strip_prefix("**"))?;
    let text = rest.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DELTA: &str = "# Spec Delta\n\n## Purpose\n\nLets users take their data out of the product in a portable format.\n\n## ADDED Requirements\n\n### Requirement: User can export data\nThe system SHALL allow users to export their data in CSV format.\n\n#### Scenario: Successful export\n- **WHEN** user clicks \"Export\" button\n- **THEN** system downloads a CSV file with all user data\n\n## MODIFIED Requirements\n\n### Requirement: Session expiry\nSessions MUST expire after 30 minutes of inactivity.\n\n#### Scenario: Idle session\n- **WHEN** the session is idle past the limit\n- **THEN** the next request asks the user to sign in again\n\n## REMOVED Requirements\n\n### Requirement: Legacy export\n**Reason**: Replaced by new export system\n**Migration**: Use new export endpoint at /api/v2/export\n\n- `### Requirement: Fax delivery`\n\n## RENAMED Requirements\n\n- FROM: `### Requirement: User login`\n- TO: `### Requirement: Account sign-in`\nFROM: ### Requirement: Old name\nTO: ### Requirement: New name\n";

    #[test]
    fn parses_all_four_operations() {
        let delta = DeltaSpec::parse(DELTA);
        assert!(delta.has_delta_sections);
        assert!(delta.issues.is_empty(), "{:?}", delta.issues);
        assert_eq!(
            delta.purpose.as_deref(),
            Some("Lets users take their data out of the product in a portable format.")
        );
        assert_eq!(delta.added.len(), 1);
        assert_eq!(delta.added[0].name, "User can export data");
        assert_eq!(delta.added[0].scenarios[0].steps.len(), 2);
        assert_eq!(delta.modified[0].name, "Session expiry");
        assert_eq!(
            delta.removed,
            [
                RemovedRequirement {
                    name: "Legacy export".to_owned(),
                    reason: Some("Replaced by new export system".to_owned()),
                    migration: Some("Use new export endpoint at /api/v2/export".to_owned()),
                },
                RemovedRequirement {
                    name: "Fax delivery".to_owned(),
                    reason: None,
                    migration: None,
                },
            ]
        );
        assert_eq!(
            delta.renamed,
            [
                Rename {
                    from: "User login".to_owned(),
                    to: "Account sign-in".to_owned()
                },
                Rename {
                    from: "Old name".to_owned(),
                    to: "New name".to_owned()
                },
            ]
        );
        assert_eq!(delta.operation_count(), 6);
    }

    #[test]
    fn section_headers_are_case_insensitive_and_repeatable() {
        let delta = DeltaSpec::parse(
            "## added requirements\n\n### Requirement: A\nThe system SHALL a.\n\n## Added Requirements ##\n\n### Requirement: B\nThe system SHALL b.\n",
        );
        assert_eq!(
            delta
                .added
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            ["A", "B"]
        );
    }

    #[test]
    fn near_miss_headers_are_not_operations() {
        for header in [
            "### ADDED Requirements",
            "## ADDED  Requirements",
            " ## ADDED Requirements",
            "## ADDED Requirement",
        ] {
            let delta = DeltaSpec::parse(&format!(
                "{header}\n\n### Requirement: A\nThe system SHALL a.\n"
            ));
            assert!(!delta.has_delta_sections, "{header}");
            assert!(delta.added.is_empty(), "{header}");
            assert!(!delta.issues.is_empty(), "{header}");
        }
    }

    #[test]
    fn unknown_requirements_section_is_flagged() {
        let delta = DeltaSpec::parse(
            "## CHANGED Requirements\n\n### Requirement: A\nThe system SHALL a.\n\n## Notes\n\n### Requirement: B\nx\n",
        );
        assert_eq!(
            delta.issues,
            [
                DeltaIssue::UnknownRequirementsSection {
                    title: "CHANGED Requirements".to_owned()
                },
                DeltaIssue::RequirementOutsideSection {
                    name: "B".to_owned()
                },
            ]
        );
    }

    #[test]
    fn unpaired_rename_lines_are_reported_with_line_numbers() {
        let delta = DeltaSpec::parse(
            "## RENAMED Requirements\n- FROM: `### Requirement: A`\n- FROM: `### Requirement: B`\n- TO: `### Requirement: C`\n- TO: `### Requirement: D`\n- FROM: `### Requirement: E`\n",
        );
        assert_eq!(
            delta.renamed,
            [Rename {
                from: "B".to_owned(),
                to: "C".to_owned()
            }]
        );
        let lines: Vec<usize> = delta
            .issues
            .iter()
            .map(|issue| match issue {
                DeltaIssue::UnpairedRename { line, .. } => *line,
                other => panic!("unexpected issue {other:?}"),
            })
            .collect();
        assert_eq!(lines, [2, 5, 6]);
    }

    #[test]
    fn fenced_examples_are_ignored() {
        let delta = DeltaSpec::parse(
            "## ADDED Requirements\n\n### Requirement: Real\nThe system SHALL work.\n\n```md\n## REMOVED Requirements\n### Requirement: Example only\n```\n\n#### Scenario: S\n- **WHEN** a\n- **THEN** b\n",
        );
        assert_eq!(delta.added.len(), 1);
        assert!(delta.removed.is_empty());
        assert_eq!(delta.added[0].scenarios.len(), 1);
    }

    #[test]
    fn file_without_operations_has_no_delta_sections() {
        let delta = DeltaSpec::parse("# Notes\n\nNothing here.\n");
        assert!(!delta.has_delta_sections);
        assert_eq!(delta.operation_count(), 0);
    }
}
