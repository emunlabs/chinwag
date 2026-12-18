// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Workflow schemas (`openspec/schemas/<name>/schema.yaml`): the artifact dependency graph a
//! change moves through. The built-in `spec-driven` schema is
//! `proposal -> specs -> design -> tasks`.

use serde::Serialize;
use thiserror::Error;

use crate::yaml::{Yaml, YamlError};

pub const DEFAULT_SCHEMA: &str = "spec-driven";
const MAX_ARTIFACTS: usize = 1000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ArtifactDef {
    pub id: String,
    /// A path relative to the change directory, or a pattern using `*` and `**`.
    pub generates: String,
    pub description: String,
    pub template: Option<String>,
    pub instruction: Option<String>,
    pub requires: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ApplyPhase {
    pub requires: Vec<String>,
    pub tracks: Option<String>,
    pub instruction: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WorkflowSchema {
    pub name: String,
    pub version: u32,
    pub description: Option<String>,
    pub artifacts: Vec<ArtifactDef>,
    pub apply: Option<ApplyPhase>,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SchemaError {
    #[error(transparent)]
    Yaml(#[from] YamlError),
    #[error("`{field}` is missing or has the wrong type")]
    Field { field: String },
    #[error("a schema needs between 1 and {MAX_ARTIFACTS} artifacts")]
    ArtifactCount,
    #[error("duplicate artifact id `{0}`")]
    DuplicateArtifact(String),
    #[error("artifact `{artifact}` requires `{dependency}`, which does not exist")]
    UnknownDependency {
        artifact: String,
        dependency: String,
    },
    #[error("cyclic dependency: {0}")]
    Cycle(String),
    #[error("artifact `{artifact}` has an unsafe or unsupported output path `{path}`")]
    UnsafePath { artifact: String, path: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactState {
    /// At least one output file exists.
    Done,
    /// The change opted out of spec deltas, which satisfies this artifact.
    Skipped,
    /// Every requirement is satisfied and no output exists yet.
    Ready,
    /// Waiting on the artifacts listed in `missing`.
    Blocked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ArtifactStatus {
    pub id: String,
    pub generates: String,
    pub state: ArtifactState,
    pub missing: Vec<String>,
}

fn field(name: &str) -> SchemaError {
    SchemaError::Field {
        field: name.to_owned(),
    }
}

fn required_str(node: &Yaml, key: &str, context: &str) -> Result<String, SchemaError> {
    node.get(key)
        .and_then(Yaml::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| field(&format!("{context}{key}")))
}

fn optional_str(node: &Yaml, key: &str, context: &str) -> Result<Option<String>, SchemaError> {
    match node.get(key) {
        None | Some(Yaml::Null) => Ok(None),
        Some(value) => value
            .as_str()
            .map(|text| Some(text.to_owned()))
            .ok_or_else(|| field(&format!("{context}{key}"))),
    }
}

fn string_list(node: &Yaml, key: &str, context: &str) -> Result<Vec<String>, SchemaError> {
    match node.get(key) {
        None | Some(Yaml::Null) => Ok(Vec::new()),
        Some(value) => value
            .as_seq()
            .and_then(|items| {
                items
                    .iter()
                    .map(|item| item.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()
            })
            .ok_or_else(|| field(&format!("{context}{key}"))),
    }
}

/// A relative `/`-separated path without `..`, drive letters, NUL, or glob syntax other than
/// `*` and `**`.
fn is_safe_output(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains(['\\', '\0', ':', '?', '[', ']', '{', '}'])
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn segment_matches(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((prefix, rest)) => name.strip_prefix(prefix).is_some_and(|tail| {
            (0..=tail.len())
                .filter(|&i| tail.is_char_boundary(i))
                .any(|i| segment_matches(rest, &tail[i..]))
        }),
    }
}

fn segments_match(pattern: &[&str], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((&"**", rest)) => (0..=path.len()).any(|skip| segments_match(rest, &path[skip..])),
        Some((first, rest)) => path
            .split_first()
            .is_some_and(|(name, tail)| segment_matches(first, name) && segments_match(rest, tail)),
    }
}

/// Matches a relative file path against a `generates` pattern.
pub fn output_matches(pattern: &str, path: &str) -> bool {
    let pattern: Vec<&str> = pattern.split('/').collect();
    let path: Vec<&str> = path.split('/').collect();
    segments_match(&pattern, &path)
}

impl WorkflowSchema {
    /// The built-in default workflow.
    pub fn spec_driven() -> Self {
        let artifact =
            |id: &str, generates: &str, description: &str, requires: &[&str]| ArtifactDef {
                id: id.to_owned(),
                generates: generates.to_owned(),
                description: description.to_owned(),
                template: Some(if id == "specs" {
                    "spec.md".to_owned()
                } else {
                    format!("{id}.md")
                }),
                instruction: None,
                requires: requires.iter().map(|id| (*id).to_owned()).collect(),
            };
        Self {
            name: DEFAULT_SCHEMA.to_owned(),
            version: 1,
            description: Some(
                "Default workflow - proposal, then specs and design, then tasks".to_owned(),
            ),
            artifacts: vec![
                artifact(
                    "proposal",
                    "proposal.md",
                    "Why the change is needed and which capabilities it touches",
                    &[],
                ),
                artifact(
                    "specs",
                    "specs/**/*.md",
                    "Requirement deltas for each capability the change touches",
                    &["proposal"],
                ),
                artifact(
                    "design",
                    "design.md",
                    "How the change will be built, with the decisions behind it",
                    &["proposal"],
                ),
                artifact(
                    "tasks",
                    "tasks.md",
                    "Checklist of the work, each item with its own verification",
                    &["specs", "design"],
                ),
            ],
            apply: Some(ApplyPhase {
                requires: vec!["tasks".to_owned()],
                tracks: Some("tasks.md".to_owned()),
                instruction: None,
            }),
        }
    }

    pub fn parse(yaml: &str) -> Result<Self, SchemaError> {
        let doc = Yaml::parse(yaml)?;
        let artifacts = doc
            .get("artifacts")
            .and_then(Yaml::as_seq)
            .ok_or_else(|| field("artifacts"))?
            .iter()
            .enumerate()
            .map(|(index, node)| {
                let context = format!("artifacts[{index}].");
                Ok(ArtifactDef {
                    id: required_str(node, "id", &context)?,
                    generates: required_str(node, "generates", &context)?,
                    description: optional_str(node, "description", &context)?.unwrap_or_default(),
                    template: optional_str(node, "template", &context)?,
                    instruction: optional_str(node, "instruction", &context)?,
                    requires: string_list(node, "requires", &context)?,
                })
            })
            .collect::<Result<Vec<_>, SchemaError>>()?;
        let apply = match doc.get("apply") {
            None | Some(Yaml::Null) => None,
            Some(node) => Some(ApplyPhase {
                requires: string_list(node, "requires", "apply.")?,
                tracks: optional_str(node, "tracks", "apply.")?,
                instruction: optional_str(node, "instruction", "apply.")?,
            }),
        };
        let schema = Self {
            name: required_str(&doc, "name", "")?,
            version: doc
                .get("version")
                .and_then(Yaml::as_u32)
                .filter(|version| *version > 0)
                .ok_or_else(|| field("version"))?,
            description: optional_str(&doc, "description", "")?,
            artifacts,
            apply,
        };
        schema.validate()?;
        Ok(schema)
    }

    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.artifacts.is_empty() || self.artifacts.len() > MAX_ARTIFACTS {
            return Err(SchemaError::ArtifactCount);
        }
        for (index, artifact) in self.artifacts.iter().enumerate() {
            if self.artifacts[..index].iter().any(|a| a.id == artifact.id) {
                return Err(SchemaError::DuplicateArtifact(artifact.id.clone()));
            }
            let template_ok = artifact.template.as_deref().is_none_or(is_safe_output);
            if !is_safe_output(&artifact.generates) || !template_ok {
                return Err(SchemaError::UnsafePath {
                    artifact: artifact.id.clone(),
                    path: artifact.generates.clone(),
                });
            }
        }
        let unknown = |owner: &str, requires: &[String]| {
            requires
                .iter()
                .find(|id| self.artifact(id).is_none())
                .map(|id| SchemaError::UnknownDependency {
                    artifact: owner.to_owned(),
                    dependency: id.clone(),
                })
        };
        for artifact in &self.artifacts {
            if let Some(error) = unknown(&artifact.id, &artifact.requires) {
                return Err(error);
            }
        }
        if let Some(apply) = &self.apply {
            if apply.requires.is_empty() {
                return Err(field("apply.requires"));
            }
            if let Some(error) = unknown("apply", &apply.requires) {
                return Err(error);
            }
        }
        if self.build_order().len() != self.artifacts.len() {
            return Err(SchemaError::Cycle(self.describe_cycle()));
        }
        Ok(())
    }

    pub fn artifact(&self, id: &str) -> Option<&ArtifactDef> {
        self.artifacts.iter().find(|artifact| artifact.id == id)
    }

    /// Artifacts in dependency order; ties keep declaration order. Artifacts on a cycle are
    /// left out, which is how [`Self::validate`] detects one.
    pub fn build_order(&self) -> Vec<&ArtifactDef> {
        let mut ordered: Vec<&ArtifactDef> = Vec::with_capacity(self.artifacts.len());
        loop {
            let next = self.artifacts.iter().find(|artifact| {
                !ordered.iter().any(|done| done.id == artifact.id)
                    && artifact
                        .requires
                        .iter()
                        .all(|id| ordered.iter().any(|done| done.id == *id))
            });
            match next {
                Some(artifact) => ordered.push(artifact),
                None => return ordered,
            }
        }
    }

    fn describe_cycle(&self) -> String {
        let ordered = self.build_order();
        let stuck = |id: &str| !ordered.iter().any(|done| done.id == id);
        let Some(start) = self.artifacts.iter().find(|a| stuck(&a.id)) else {
            return String::new();
        };
        let mut path = vec![start.id.as_str()];
        let mut current = start;
        while let Some(next) = current
            .requires
            .iter()
            .filter(|id| stuck(id))
            .find_map(|id| self.artifact(id))
        {
            let closes = path.contains(&next.id.as_str());
            path.push(next.id.as_str());
            if closes {
                break;
            }
            current = next;
        }
        path.join(" -> ")
    }

    /// Progress of each artifact given the files present in a change directory (relative
    /// `/`-separated paths). With `skip_specs`, artifacts generated under `specs/` count as
    /// satisfied without output.
    pub fn status(&self, files: &[String], skip_specs: bool) -> Vec<ArtifactStatus> {
        let satisfied = |artifact: &ArtifactDef| {
            if files
                .iter()
                .any(|file| output_matches(&artifact.generates, file))
            {
                Some(ArtifactState::Done)
            } else if skip_specs && artifact.generates.starts_with("specs/") {
                Some(ArtifactState::Skipped)
            } else {
                None
            }
        };
        self.artifacts
            .iter()
            .map(|artifact| {
                let missing: Vec<String> = artifact
                    .requires
                    .iter()
                    .filter(|id| {
                        self.artifact(id)
                            .is_some_and(|dep| satisfied(dep).is_none())
                    })
                    .cloned()
                    .collect();
                let state = satisfied(artifact).unwrap_or(if missing.is_empty() {
                    ArtifactState::Ready
                } else {
                    ArtifactState::Blocked
                });
                ArtifactStatus {
                    id: artifact.id.clone(),
                    generates: artifact.generates.clone(),
                    missing: if matches!(state, ArtifactState::Blocked) {
                        missing
                    } else {
                        Vec::new()
                    },
                    state,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(schema: &WorkflowSchema) -> Vec<&str> {
        schema.build_order().iter().map(|a| a.id.as_str()).collect()
    }

    #[test]
    fn built_in_schema_is_the_spec_driven_dag() {
        let schema = WorkflowSchema::spec_driven();
        assert_eq!(schema.name, "spec-driven");
        assert_eq!(schema.version, 1);
        assert_eq!(ids(&schema), ["proposal", "specs", "design", "tasks"]);
        assert_eq!(
            schema.artifact("proposal").unwrap().requires,
            Vec::<String>::new()
        );
        assert_eq!(schema.artifact("specs").unwrap().requires, ["proposal"]);
        assert_eq!(schema.artifact("specs").unwrap().generates, "specs/**/*.md");
        assert_eq!(schema.artifact("design").unwrap().requires, ["proposal"]);
        assert_eq!(
            schema.artifact("tasks").unwrap().requires,
            ["specs", "design"]
        );
        let apply = schema.apply.as_ref().unwrap();
        assert_eq!(apply.requires, ["tasks"]);
        assert_eq!(apply.tracks.as_deref(), Some("tasks.md"));
        assert_eq!(schema.validate(), Ok(()));
    }

    #[test]
    fn parses_the_reference_schema_file_shape() {
        let schema = WorkflowSchema::parse(
            "name: custom\nversion: 2\ndescription: Custom flow\nartifacts:\n  - id: brief\n    generates: brief.md\n    description: The brief\n    template: brief.md\n    instruction: |\n      Write the brief.\n\n      Sections:\n      - **Why**: the reason\n    requires: []\n  - id: plan\n    generates: plan.md\n    description: The plan\n    template: plan.md\n    requires:\n      - brief\napply:\n  requires: [plan]\n  tracks: plan.md\n  instruction: |\n    Work through the plan.\n",
        )
        .unwrap();
        assert_eq!(ids(&schema), ["brief", "plan"]);
        assert_eq!(
            schema.artifacts[0].instruction.as_deref(),
            Some("Write the brief.\n\nSections:\n- **Why**: the reason\n")
        );
        assert_eq!(
            schema.apply.unwrap().instruction.as_deref(),
            Some("Work through the plan.\n")
        );
    }

    #[test]
    fn build_order_is_topological_even_when_declared_backwards() {
        let schema = WorkflowSchema::parse(
            "name: s\nversion: 1\nartifacts:\n  - id: c\n    generates: c.md\n    requires: [b]\n  - id: b\n    generates: b.md\n    requires: [a]\n  - id: a\n    generates: a.md\n",
        )
        .unwrap();
        assert_eq!(ids(&schema), ["a", "b", "c"]);
    }

    fn parse_error(yaml: &str) -> SchemaError {
        WorkflowSchema::parse(yaml).expect_err("schema must be refused")
    }

    #[test]
    fn invalid_schemas_are_refused() {
        assert_eq!(
            parse_error("version: 1\nartifacts:\n  - id: a\n    generates: a.md\n"),
            field("name")
        );
        assert_eq!(
            parse_error("name: s\nartifacts:\n  - id: a\n    generates: a.md\n"),
            field("version")
        );
        assert_eq!(
            parse_error("name: s\nversion: 0\nartifacts:\n  - id: a\n    generates: a.md\n"),
            field("version")
        );
        assert_eq!(parse_error("name: s\nversion: 1\n"), field("artifacts"));
        assert_eq!(
            parse_error("name: s\nversion: 1\nartifacts: []\n"),
            SchemaError::ArtifactCount
        );
        assert_eq!(
            parse_error("name: s\nversion: 1\nartifacts:\n  - id: a\n"),
            field("artifacts[0].generates")
        );
        assert_eq!(
            parse_error(
                "name: s\nversion: 1\nartifacts:\n  - id: a\n    generates: a.md\n  - id: a\n    generates: b.md\n"
            ),
            SchemaError::DuplicateArtifact("a".to_owned())
        );
        assert_eq!(
            parse_error(
                "name: s\nversion: 1\nartifacts:\n  - id: a\n    generates: a.md\n    requires: [ghost]\n"
            ),
            SchemaError::UnknownDependency {
                artifact: "a".to_owned(),
                dependency: "ghost".to_owned()
            }
        );
        assert_eq!(
            parse_error(
                "name: s\nversion: 1\nartifacts:\n  - id: a\n    generates: a.md\napply:\n  requires: [ghost]\n"
            ),
            SchemaError::UnknownDependency {
                artifact: "apply".to_owned(),
                dependency: "ghost".to_owned()
            }
        );
        assert_eq!(
            parse_error(
                "name: s\nversion: 1\nartifacts:\n  - id: a\n    generates: a.md\n    requires: [b]\n  - id: b\n    generates: b.md\n    requires: [a]\n"
            ),
            SchemaError::Cycle("a -> b -> a".to_owned())
        );
        assert_eq!(
            parse_error(
                "name: s\nversion: 1\nartifacts:\n  - id: a\n    generates: a.md\n    requires: [a]\n"
            ),
            SchemaError::Cycle("a -> a".to_owned())
        );
    }

    #[test]
    fn output_paths_that_escape_the_change_are_refused() {
        for path in [
            "../outside.md",
            "/etc/passwd",
            "a/../../b.md",
            "C:\\\\x.md",
            "a//b.md",
            "docs/[ab].md",
            "{a,b}.md",
        ] {
            let yaml =
                format!("name: s\nversion: 1\nartifacts:\n  - id: a\n    generates: \"{path}\"\n");
            assert!(
                matches!(parse_error(&yaml), SchemaError::UnsafePath { .. }),
                "{path}"
            );
        }
    }

    #[test]
    fn output_patterns_match_like_globs() {
        assert!(output_matches("proposal.md", "proposal.md"));
        assert!(!output_matches("proposal.md", "nested/proposal.md"));
        assert!(output_matches("specs/**/*.md", "specs/auth/spec.md"));
        assert!(output_matches(
            "specs/**/*.md",
            "specs/identity/auth/spec.md"
        ));
        assert!(output_matches("specs/**/*.md", "specs/notes.md"));
        assert!(!output_matches("specs/**/*.md", "specs/auth/spec.txt"));
        assert!(!output_matches("specs/**/*.md", "design.md"));
        assert!(output_matches("docs/*-plan.md", "docs/q3-plan.md"));
        assert!(!output_matches("docs/*-plan.md", "docs/a/q3-plan.md"));
        assert!(output_matches("**", "anything/at/all"));
    }

    fn states(files: &[&str], skip_specs: bool) -> Vec<(String, ArtifactState, Vec<String>)> {
        let files: Vec<String> = files.iter().map(|f| (*f).to_owned()).collect();
        WorkflowSchema::spec_driven()
            .status(&files, skip_specs)
            .into_iter()
            .map(|s| (s.id, s.state, s.missing))
            .collect()
    }

    #[test]
    fn status_walks_the_dag_as_files_appear() {
        use ArtifactState::{Blocked, Done, Ready};
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            states(&[], false),
            [
                ("proposal".to_owned(), Ready, vec![]),
                ("specs".to_owned(), Blocked, s(&["proposal"])),
                ("design".to_owned(), Blocked, s(&["proposal"])),
                ("tasks".to_owned(), Blocked, s(&["specs", "design"])),
            ]
        );
        assert_eq!(
            states(&["proposal.md", "specs/auth/spec.md"], false),
            [
                ("proposal".to_owned(), Done, vec![]),
                ("specs".to_owned(), Done, vec![]),
                ("design".to_owned(), Ready, vec![]),
                ("tasks".to_owned(), Blocked, s(&["design"])),
            ]
        );
        assert!(
            states(
                &["proposal.md", "specs/auth/spec.md", "design.md", "tasks.md"],
                false
            )
            .iter()
            .all(|(_, state, _)| *state == Done)
        );
    }

    #[test]
    fn skip_specs_satisfies_the_specs_artifact() {
        use ArtifactState::{Done, Ready, Skipped};
        assert_eq!(
            states(&["proposal.md", "design.md"], true),
            [
                ("proposal".to_owned(), Done, vec![]),
                ("specs".to_owned(), Skipped, vec![]),
                ("design".to_owned(), Done, vec![]),
                ("tasks".to_owned(), Ready, vec![]),
            ]
        );
    }
}
