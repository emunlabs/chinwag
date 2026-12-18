// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Living specs: `### Requirement:` blocks with normative `SHALL` / `MUST` clauses and
//! `#### Scenario:` blocks with `WHEN` / `THEN` / `AND` steps.

use serde::Serialize;

use crate::markdown::{
    contains_word, fence_mask, heading, normalize, requirement_header, scenario_header,
    section_header, strip_prefix_ignore_case, tidy,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NormativeKeyword {
    Shall,
    ShallNot,
    Must,
    MustNot,
}

/// One line of a requirement's description that carries a normative keyword.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NormativeClause {
    pub keyword: NormativeKeyword,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKeyword {
    Given,
    When,
    Then,
    And,
    But,
}

impl StepKeyword {
    const ALL: [(Self, &'static str); 5] = [
        (Self::Given, "GIVEN"),
        (Self::When, "WHEN"),
        (Self::Then, "THEN"),
        (Self::And, "AND"),
        (Self::But, "BUT"),
    ];

    pub fn as_str(self) -> &'static str {
        Self::ALL
            .iter()
            .find_map(|(keyword, text)| (*keyword == self).then_some(*text))
            .unwrap_or("AND")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Step {
    pub keyword: StepKeyword,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Scenario {
    pub title: String,
    /// `false` for a level-four heading without the `Scenario:` label.
    pub labelled: bool,
    pub steps: Vec<Step>,
    /// `false` when nothing but blank lines follows the heading.
    pub has_body: bool,
}

impl Scenario {
    pub fn has_trigger(&self) -> bool {
        self.steps
            .iter()
            .any(|step| matches!(step.keyword, StepKeyword::When | StepKeyword::Given))
    }

    pub fn has_outcome(&self) -> bool {
        self.steps
            .iter()
            .any(|step| step.keyword == StepKeyword::Then)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Requirement {
    pub name: String,
    /// Prose between the header and the first nested heading, one entry per source line.
    pub description: String,
    pub clauses: Vec<NormativeClause>,
    pub scenarios: Vec<Scenario>,
    /// The block exactly as written, header included, without trailing whitespace. Merging
    /// moves this text verbatim so archived specs keep the author's formatting.
    pub raw: String,
}

impl Requirement {
    /// Builds a requirement in canonical formatting.
    pub fn new(name: &str, description: &str, scenarios: Vec<Scenario>) -> Self {
        let mut raw = format!("### Requirement: {}\n{}\n", name.trim(), description.trim());
        for scenario in &scenarios {
            raw.push_str(&format!("\n#### Scenario: {}\n", scenario.title));
            for step in &scenario.steps {
                raw.push_str(&format!("- **{}** {}\n", step.keyword.as_str(), step.text));
            }
        }
        Self::parse_block(raw.trim_end())
    }

    /// Parses one block whose first line is the `### Requirement:` header.
    pub(crate) fn parse_block(raw: &str) -> Self {
        let lines: Vec<&str> = raw.split('\n').collect();
        let mask = fence_mask(&lines);
        let name = lines
            .first()
            .and_then(|line| requirement_header(line))
            .unwrap_or_default()
            .to_owned();

        let body_end = (1..lines.len())
            .find(|&i| !mask[i] && heading(lines[i]).is_some())
            .unwrap_or(lines.len());
        let description = describe(&lines[1..body_end], &mask[1..body_end]);
        let clauses = description.lines().filter_map(clause).collect();

        let mut scenarios = Vec::new();
        let mut index = body_end;
        while index < lines.len() {
            let Some((title, labelled)) = scenario_header(lines[index]).filter(|_| !mask[index])
            else {
                index += 1;
                continue;
            };
            let end = (index + 1..lines.len())
                .find(|&i| !mask[i] && heading(lines[i]).is_some_and(|(level, _)| level <= 4))
                .unwrap_or(lines.len());
            let body = &lines[index + 1..end];
            scenarios.push(Scenario {
                title: title.to_owned(),
                labelled,
                steps: body
                    .iter()
                    .zip(&mask[index + 1..end])
                    .filter(|(_, fenced)| !**fenced)
                    .filter_map(|(line, _)| step(line))
                    .collect(),
                has_body: body.iter().any(|line| !line.trim().is_empty()),
            });
            index = end;
        }

        Self {
            name,
            description,
            clauses,
            scenarios,
            raw: raw.to_owned(),
        }
    }

    pub fn is_normative(&self) -> bool {
        !self.clauses.is_empty()
    }

    /// Scenarios that count toward the one-scenario minimum.
    pub fn scenario_count(&self) -> usize {
        self.scenarios.iter().filter(|s| s.has_body).count()
    }
}

/// Requirement text: non-blank, unfenced lines. `**Label**:` metadata lines are dropped
/// unless they are the only content.
fn describe(lines: &[&str], mask: &[bool]) -> String {
    let content: Vec<&str> = lines
        .iter()
        .zip(mask)
        .filter(|(line, fenced)| !**fenced && !line.trim().is_empty())
        .map(|(line, _)| line.trim())
        .collect();
    let is_metadata = |line: &&str| {
        line.strip_prefix("**")
            .and_then(|rest| rest.split_once("**"))
            .is_some_and(|(label, after)| {
                !label.is_empty() && !label.contains('*') && after.starts_with(':')
            })
    };
    let prose: Vec<&str> = content
        .iter()
        .copied()
        .filter(|l| !is_metadata(l))
        .collect();
    if prose.is_empty() { content } else { prose }.join("\n")
}

fn clause(line: &str) -> Option<NormativeClause> {
    let keyword = if contains_word(line, "SHALL NOT") {
        NormativeKeyword::ShallNot
    } else if contains_word(line, "MUST NOT") {
        NormativeKeyword::MustNot
    } else if contains_word(line, "SHALL") {
        NormativeKeyword::Shall
    } else if contains_word(line, "MUST") {
        NormativeKeyword::Must
    } else {
        return None;
    };
    Some(NormativeClause {
        keyword,
        text: line.to_owned(),
    })
}

/// Parses `- **WHEN** text`, `**When:** text`, or a bare upper-case `WHEN text`.
fn step(line: &str) -> Option<Step> {
    let mut text = line.trim();
    if let Some(rest) = ["- ", "* ", "+ "]
        .iter()
        .find_map(|bullet| text.strip_prefix(bullet))
    {
        text = rest.trim_start();
    }
    let named = |label: &str, exact_case: bool| {
        StepKeyword::ALL.iter().find_map(|(keyword, name)| {
            let matches = if exact_case {
                *name == label
            } else {
                name.eq_ignore_ascii_case(label)
            };
            matches.then_some(*keyword)
        })
    };
    let finish = |keyword, rest: &str| Step {
        keyword,
        text: rest.trim_start().trim_start_matches(':').trim().to_owned(),
    };
    for marker in ["**", "__"] {
        if let Some((label, rest)) = text
            .strip_prefix(marker)
            .and_then(|inner| inner.split_once(marker))
        {
            let label = label.trim().trim_end_matches(':').trim_end();
            return named(label, false).map(|keyword| finish(keyword, rest));
        }
    }
    let end = text.find([' ', ':', '\t']).unwrap_or(text.len());
    named(&text[..end], true).map(|keyword| finish(keyword, &text[end..]))
}

/// A requirement block located inside a spec file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block {
    pub name: String,
    pub raw: String,
}

/// A spec file split around its `## Requirements` section so a merge can rewrite the
/// requirement blocks and leave every other byte where the author put it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SpecLayout {
    pub before: String,
    pub header_line: String,
    pub preamble: String,
    pub blocks: Vec<Block>,
    pub after: String,
}

fn is_requirements_header(line: &str) -> bool {
    section_header(line).is_some_and(|title| title.eq_ignore_ascii_case("requirements"))
}

/// Requirement blocks in `lines`, each ending at the next requirement header or `##` heading.
pub(crate) fn blocks_in(lines: &[&str], mask: &[bool]) -> (usize, Vec<Block>) {
    let starts: Vec<usize> = (0..lines.len())
        .filter(|&i| !mask[i] && requirement_header(lines[i]).is_some())
        .collect();
    let blocks = starts
        .iter()
        .enumerate()
        .map(|(n, &start)| {
            let limit = starts.get(n + 1).copied().unwrap_or(lines.len());
            let end = (start + 1..limit)
                .find(|&i| !mask[i] && section_header(lines[i]).is_some())
                .unwrap_or(limit);
            Block {
                name: requirement_header(lines[start])
                    .unwrap_or_default()
                    .to_owned(),
                raw: lines[start..end].join("\n").trim_end().to_owned(),
            }
        })
        .collect();
    (starts.first().copied().unwrap_or(lines.len()), blocks)
}

impl SpecLayout {
    pub(crate) fn parse(normalized: &str) -> Self {
        let lines: Vec<&str> = normalized.split('\n').collect();
        let mask = fence_mask(&lines);
        let Some(header) = (0..lines.len()).find(|&i| !mask[i] && is_requirements_header(lines[i]))
        else {
            return Self {
                before: normalized.trim_end().to_owned(),
                header_line: "## Requirements".to_owned(),
                preamble: String::new(),
                blocks: Vec::new(),
                after: String::new(),
            };
        };
        let end = (header + 1..lines.len())
            .find(|&i| !mask[i] && section_header(lines[i]).is_some())
            .unwrap_or(lines.len());
        let section = &lines[header + 1..end];
        let (first, blocks) = blocks_in(section, &mask[header + 1..end]);
        Self {
            before: lines[..header].join("\n"),
            header_line: lines[header].to_owned(),
            preamble: section[..first].join("\n").trim().to_owned(),
            blocks,
            after: lines[end..].join("\n"),
        }
    }

    pub(crate) fn render(&self) -> String {
        let mut body: Vec<&str> = Vec::new();
        if !self.preamble.trim().is_empty() {
            body.push(self.preamble.trim_end());
        }
        body.extend(self.blocks.iter().map(|block| block.raw.as_str()));
        let body = body.join("\n\n");
        let parts = [
            self.before.trim_end(),
            self.header_line.as_str(),
            body.trim_end(),
            self.after.trim(),
        ];
        let text = parts
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("\n\n");
        tidy(&text)
    }
}

/// A structural defect that makes a living spec unsafe to merge into.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "detail")]
pub enum StructureIssue {
    /// A `## ADDED|MODIFIED|REMOVED|RENAMED Requirements` header in a living spec.
    DeltaHeader(String),
    /// A `### Requirement:` header outside the `## Requirements` section.
    RequirementOutsideSection(String),
    DuplicateRequirement(String),
}

/// A parsed living spec (`openspec/specs/<capability>/spec.md`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SpecDoc {
    pub title: Option<String>,
    pub purpose: Option<String>,
    pub has_requirements_section: bool,
    pub requirements: Vec<Requirement>,
    pub structure_issues: Vec<StructureIssue>,
}

/// Body of the first unfenced `## Purpose` section, trimmed. `None` when absent or blank.
pub(crate) fn purpose_of(lines: &[&str], mask: &[bool]) -> Option<String> {
    let start = (0..lines.len()).find(|&i| {
        !mask[i] && section_header(lines[i]).is_some_and(|t| t.eq_ignore_ascii_case("purpose"))
    })?;
    let end = (start + 1..lines.len())
        .find(|&i| !mask[i] && section_header(lines[i]).is_some())
        .unwrap_or(lines.len());
    let body = lines[start + 1..end].join("\n").trim().to_owned();
    (!body.is_empty()).then_some(body)
}

pub(crate) fn delta_operation(title: &str) -> Option<&'static str> {
    ["ADDED", "MODIFIED", "REMOVED", "RENAMED"]
        .into_iter()
        .find(|operation| {
            strip_prefix_ignore_case(title, operation)
                .is_some_and(|rest| rest.eq_ignore_ascii_case(" requirements"))
        })
}

impl SpecDoc {
    pub fn parse(markdown: &str) -> Self {
        let normalized = normalize(markdown);
        let lines: Vec<&str> = normalized.split('\n').collect();
        let mask = fence_mask(&lines);
        let layout = SpecLayout::parse(&normalized);

        let title = (0..lines.len()).find_map(|i| {
            heading(lines[i])
                .filter(|(level, _)| !mask[i] && *level == 1)
                .map(|(_, title)| title.to_owned())
        });
        let has_requirements_section =
            (0..lines.len()).any(|i| !mask[i] && is_requirements_header(lines[i]));

        let mut structure_issues = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if !mask[i]
                && let Some(title) = section_header(line)
                && delta_operation(title).is_some()
            {
                structure_issues.push(StructureIssue::DeltaHeader(title.to_owned()));
            }
        }
        let (_, all_blocks) = blocks_in(&lines, &mask);
        let mut outside: Vec<&str> = all_blocks.iter().map(|b| b.name.as_str()).collect();
        for block in &layout.blocks {
            if let Some(position) = outside.iter().position(|name| *name == block.name) {
                outside.remove(position);
            }
        }
        structure_issues.extend(
            outside
                .into_iter()
                .map(|name| StructureIssue::RequirementOutsideSection(name.to_owned())),
        );
        for (index, block) in layout.blocks.iter().enumerate() {
            if layout.blocks[..index].iter().any(|b| b.name == block.name)
                && !structure_issues
                    .contains(&StructureIssue::DuplicateRequirement(block.name.clone()))
            {
                structure_issues.push(StructureIssue::DuplicateRequirement(block.name.clone()));
            }
        }

        Self {
            title,
            purpose: purpose_of(&lines, &mask),
            has_requirements_section,
            requirements: layout
                .blocks
                .iter()
                .map(|block| Requirement::parse_block(&block.raw))
                .collect(),
            structure_issues,
        }
    }

    /// Canonical Markdown for a spec built from structured data.
    pub fn render(title: &str, purpose: &str, requirements: &[Requirement]) -> String {
        let mut text = format!(
            "# {}\n\n## Purpose\n{}\n\n## Requirements\n",
            title.trim(),
            purpose.trim()
        );
        for requirement in requirements {
            text.push('\n');
            text.push_str(&requirement.raw);
            text.push('\n');
        }
        tidy(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = "# Auth Specification\n\n## Purpose\nLets people sign in and stay signed in across visits.\n\n## Notes\nBackground only.\n\n## Requirements\n\nShared preamble.\n\n### Requirement: User login\nThe system SHALL let a registered user sign in.\nIt MUST NOT reveal which field was wrong.\n\n#### Scenario: Valid credentials\n- **WHEN** the user submits a valid email and password\n- **THEN** the system starts a session\n- **AND** shows the dashboard\n\n#### Scenario: Wrong password\n- **GIVEN** a registered user\n- **WHEN** the password is wrong\n- **THEN** sign-in is refused\n\n### Requirement: Session expiry\nSessions MUST expire after inactivity.\n\n```md\n### Requirement: Not real\n#### Scenario: Not real either\n```\n\n#### Scenario: Idle session\n- WHEN the session is idle past the limit\n- THEN the next request asks the user to sign in again\n\n## Appendix\nTrailing text.\n";

    #[test]
    fn parses_title_purpose_requirements_and_scenarios() {
        let spec = SpecDoc::parse(SPEC);
        assert_eq!(spec.title.as_deref(), Some("Auth Specification"));
        assert_eq!(
            spec.purpose.as_deref(),
            Some("Lets people sign in and stay signed in across visits.")
        );
        assert!(spec.has_requirements_section);
        assert!(spec.structure_issues.is_empty());
        assert_eq!(
            spec.requirements
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            ["User login", "Session expiry"]
        );

        let login = &spec.requirements[0];
        assert_eq!(
            login.description,
            "The system SHALL let a registered user sign in.\nIt MUST NOT reveal which field was wrong."
        );
        assert_eq!(
            login.clauses.iter().map(|c| c.keyword).collect::<Vec<_>>(),
            [NormativeKeyword::Shall, NormativeKeyword::MustNot]
        );
        assert_eq!(login.scenarios.len(), 2);
        assert_eq!(login.scenarios[0].title, "Valid credentials");
        assert_eq!(
            login.scenarios[0].steps,
            [
                Step {
                    keyword: StepKeyword::When,
                    text: "the user submits a valid email and password".to_owned()
                },
                Step {
                    keyword: StepKeyword::Then,
                    text: "the system starts a session".to_owned()
                },
                Step {
                    keyword: StepKeyword::And,
                    text: "shows the dashboard".to_owned()
                },
            ]
        );
        assert_eq!(login.scenarios[1].steps[0].keyword, StepKeyword::Given);
        assert!(login.scenarios[1].has_trigger() && login.scenarios[1].has_outcome());
    }

    #[test]
    fn headings_inside_fences_are_not_structure() {
        let spec = SpecDoc::parse(SPEC);
        let expiry = &spec.requirements[1];
        assert_eq!(expiry.scenarios.len(), 1);
        assert_eq!(expiry.scenarios[0].title, "Idle session");
        assert_eq!(expiry.scenarios[0].steps.len(), 2);
        assert!(expiry.raw.contains("### Requirement: Not real"));
        assert!(!expiry.raw.contains("Trailing text."));
    }

    #[test]
    fn step_forms_are_recognised() {
        let parse = |line: &str| step(line).map(|s| (s.keyword, s.text));
        assert_eq!(
            parse("- **WHEN** x"),
            Some((StepKeyword::When, "x".to_owned()))
        );
        assert_eq!(
            parse("* **Then:** y"),
            Some((StepKeyword::Then, "y".to_owned()))
        );
        assert_eq!(
            parse("**GIVEN**: z"),
            Some((StepKeyword::Given, "z".to_owned()))
        );
        assert_eq!(
            parse("- __and__ more"),
            Some((StepKeyword::And, "more".to_owned()))
        );
        assert_eq!(
            parse("  - BUT not this"),
            Some((StepKeyword::But, "not this".to_owned()))
        );
        assert_eq!(
            parse("THEN: done"),
            Some((StepKeyword::Then, "done".to_owned()))
        );
        assert_eq!(parse("- when lower case bare"), None);
        assert_eq!(parse("- WHENEVER it rains"), None);
        assert_eq!(parse("plain prose"), None);
        assert_eq!(parse("- **Note** something"), None);
    }

    #[test]
    fn metadata_lines_are_not_requirement_text_unless_alone() {
        let with_prose = Requirement::parse_block(
            "### Requirement: Old export\n**Reason**: replaced\nThe system SHALL export.",
        );
        assert_eq!(with_prose.description, "The system SHALL export.");
        let only_metadata =
            Requirement::parse_block("### Requirement: Old export\n**Reason**: replaced");
        assert_eq!(only_metadata.description, "**Reason**: replaced");
    }

    #[test]
    fn scenario_without_body_does_not_count() {
        let requirement = Requirement::parse_block(
            "### Requirement: R\nThe system SHALL work.\n\n#### Scenario: Empty\n\n#### Scenario: Real\n- **WHEN** a\n- **THEN** b",
        );
        assert_eq!(requirement.scenarios.len(), 2);
        assert_eq!(requirement.scenario_count(), 1);
    }

    #[test]
    fn layout_round_trips_and_preserves_surrounding_sections() {
        let layout = SpecLayout::parse(&normalize(SPEC));
        assert_eq!(layout.preamble, "Shared preamble.");
        assert_eq!(layout.blocks.len(), 2);
        assert!(layout.before.contains("## Notes\nBackground only."));
        assert!(layout.after.starts_with("## Appendix"));
        assert_eq!(layout.render(), SPEC);
    }

    #[test]
    fn structure_issues_are_reported() {
        let spec = SpecDoc::parse(
            "# T\n\n### Requirement: Stray\nThe system SHALL x.\n\n## ADDED Requirements\n\n## Requirements\n\n### Requirement: A\nx\n\n### Requirement: A\ny\n",
        );
        assert_eq!(
            spec.structure_issues,
            [
                StructureIssue::DeltaHeader("ADDED Requirements".to_owned()),
                StructureIssue::RequirementOutsideSection("Stray".to_owned()),
                StructureIssue::DuplicateRequirement("A".to_owned()),
            ]
        );
    }

    #[test]
    fn built_requirement_renders_and_reparses_identically() {
        let built = Requirement::new(
            "Export data",
            "The system SHALL export data as CSV.",
            vec![Scenario {
                title: "Successful export".to_owned(),
                labelled: true,
                steps: vec![
                    Step {
                        keyword: StepKeyword::When,
                        text: "the user selects Export".to_owned(),
                    },
                    Step {
                        keyword: StepKeyword::Then,
                        text: "a CSV file downloads".to_owned(),
                    },
                ],
                has_body: true,
            }],
        );
        assert_eq!(
            built.raw,
            "### Requirement: Export data\nThe system SHALL export data as CSV.\n\n#### Scenario: Successful export\n- **WHEN** the user selects Export\n- **THEN** a CSV file downloads"
        );
        let rendered = SpecDoc::render(
            "Export Specification",
            "Lets people take their data with them in a portable format.",
            std::slice::from_ref(&built),
        );
        let reparsed = SpecDoc::parse(&rendered);
        assert_eq!(reparsed.requirements, [built]);
        assert_eq!(reparsed.title.as_deref(), Some("Export Specification"));
    }

    #[test]
    fn spec_without_requirements_section_parses_empty() {
        let spec = SpecDoc::parse("# T\n\n## Purpose\nSomething.\n");
        assert!(!spec.has_requirements_section);
        assert!(spec.requirements.is_empty());
    }
}
