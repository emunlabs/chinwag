// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Up-front, read-only look at what a developer already has installed, and a recommended
//! team layout built from it.
//!
//! The probe is local and passive. It reads two environment variables (`PATH` and `HOME`),
//! asks the filesystem whether named programs and folders exist, and reads four project
//! manifests (`Cargo.toml`, `package.json`, `pyproject.toml`, `go.mod`) plus the spec folders.
//! It never runs a program, never opens a network connection, never reads any other
//! environment variable, and never opens `.env` files, key files, or tool settings. The
//! report carries labels and counts only: no absolute paths, user names, or file contents.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::fsx::{self, Kind};
use crate::import::{SpecFormat, load_workspace_view};

/// The inputs of a probe, separated from the process so tests can supply their own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProbeEnv {
    /// Directories searched for programs, in order.
    pub path_dirs: Vec<PathBuf>,
    /// The user's home directory, for personal skill folders.
    pub home: Option<PathBuf>,
}

impl ProbeEnv {
    /// Reads `PATH` and `HOME` from the current process and nothing else.
    pub fn from_process() -> Self {
        Self {
            path_dirs: std::env::var_os("PATH")
                .map(|path| std::env::split_paths(&path).collect())
                .unwrap_or_default(),
            home: std::env::var_os("HOME").map(PathBuf::from),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolKind {
    CodingCli,
    Editor,
    LocalRuntime,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Maker {
    Anthropic,
    OpenAi,
    Google,
    Other,
    Local,
}

struct ToolSpec {
    id: &'static str,
    label: &'static str,
    binary: &'static str,
    kind: ToolKind,
    maker: Maker,
}

/// Coding tools looked up by program name, in order of preference for the builder role.
const TOOLS: [ToolSpec; 6] = [
    ToolSpec {
        id: "claude_code",
        label: "Claude Code",
        binary: "claude",
        kind: ToolKind::CodingCli,
        maker: Maker::Anthropic,
    },
    ToolSpec {
        id: "codex_cli",
        label: "Codex CLI",
        binary: "codex",
        kind: ToolKind::CodingCli,
        maker: Maker::OpenAi,
    },
    ToolSpec {
        id: "gemini_cli",
        label: "Gemini CLI",
        binary: "gemini",
        kind: ToolKind::CodingCli,
        maker: Maker::Google,
    },
    ToolSpec {
        id: "cursor",
        label: "Cursor",
        binary: "cursor",
        kind: ToolKind::Editor,
        maker: Maker::Other,
    },
    ToolSpec {
        id: "vs_code",
        label: "VS Code",
        binary: "code",
        kind: ToolKind::Editor,
        maker: Maker::Other,
    },
    ToolSpec {
        id: "ollama",
        label: "Ollama",
        binary: "ollama",
        kind: ToolKind::LocalRuntime,
        maker: Maker::Local,
    },
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DetectedTool {
    pub id: &'static str,
    pub label: &'static str,
    pub kind: ToolKind,
    pub installed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DetectedStack {
    pub language: &'static str,
    pub manifest: &'static str,
    /// How this project runs its tests, when that can be told from the manifest.
    pub test_command: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Personal,
    Project,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SkillLibrary {
    pub label: &'static str,
    pub scope: Scope,
    pub skill_count: usize,
    /// Skill folder names, sorted, capped at [`MAX_LISTED_SKILLS`].
    pub skills: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DetectedSpecFormat {
    pub format: SpecFormat,
    pub label: &'static str,
    pub item_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleSlot {
    CoArchitect,
    Builder,
    Reviewer,
    Specs,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlueprintRole {
    pub slot: RoleSlot,
    pub title: &'static str,
    pub summary: String,
    /// Label of the installed tool suggested for this role.
    pub tool: Option<&'static str>,
    pub ready: bool,
    /// Up to three installed skills that suit the role.
    pub skills: Vec<String>,
    /// What to do to make the role ready, when it is not.
    pub next_step: Option<&'static str>,
}

/// The recommended four-role layout, ready to render as cards.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OrgBlueprint {
    pub headline: &'static str,
    pub roles: Vec<BlueprintRole>,
    pub cost_note: &'static str,
    pub launch_prompt: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SetupReport {
    pub tools: Vec<DetectedTool>,
    pub stacks: Vec<DetectedStack>,
    pub skill_libraries: Vec<SkillLibrary>,
    pub spec_formats: Vec<DetectedSpecFormat>,
    pub blueprint: OrgBlueprint,
}

pub const MAX_LISTED_SKILLS: usize = 50;
const MAX_ROLE_SKILLS: usize = 3;

/// Whether `dir/name` is a program the user could run. The file is only inspected, never run.
fn is_program(dir: &Path, name: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(dir.join(name))
            .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        ["", ".exe", ".cmd", ".bat"]
            .iter()
            .any(|extension| dir.join(format!("{name}{extension}")).is_file())
    }
}

/// Looks `name` up in absolute `PATH` entries only. Relative entries such as `.` would make
/// the answer depend on the current directory, which a repository controls.
fn on_path(env: &ProbeEnv, name: &str) -> bool {
    env.path_dirs
        .iter()
        .filter(|dir| dir.is_absolute())
        .any(|dir| is_program(dir, name))
}

fn exists(root: &Path, name: &str) -> bool {
    matches!(fsx::kind(root, &root.join(name)), Ok(Some(Kind::File)))
}

fn manifest(root: &Path, name: &str) -> Option<String> {
    fsx::read_text(root, &root.join(name)).ok().flatten()
}

fn node_stack(root: &Path) -> DetectedStack {
    let manager = [
        ("pnpm-lock.yaml", "pnpm"),
        ("yarn.lock", "yarn"),
        ("bun.lock", "bun"),
        ("bun.lockb", "bun"),
    ]
    .iter()
    .find_map(|(lockfile, manager)| exists(root, lockfile).then_some(*manager))
    .unwrap_or("npm");
    let has_test_script = manifest(root, "package.json")
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|json| {
            json.get("scripts")?
                .get("test")?
                .as_str()
                .map(|s| !s.trim().is_empty())
        })
        .unwrap_or(false);
    DetectedStack {
        language: if exists(root, "tsconfig.json") {
            "TypeScript"
        } else {
            "JavaScript"
        },
        manifest: "package.json",
        test_command: has_test_script.then(|| format!("{manager} test")),
    }
}

fn detect_stacks(root: &Path) -> Vec<DetectedStack> {
    let mut stacks = Vec::new();
    if exists(root, "Cargo.toml") {
        stacks.push(DetectedStack {
            language: "Rust",
            manifest: "Cargo.toml",
            test_command: Some("cargo test".to_owned()),
        });
    }
    if exists(root, "package.json") {
        stacks.push(node_stack(root));
    }
    if exists(root, "pyproject.toml") {
        let uses_pytest =
            manifest(root, "pyproject.toml").is_some_and(|text| text.contains("pytest"));
        stacks.push(DetectedStack {
            language: "Python",
            manifest: "pyproject.toml",
            test_command: Some(
                if uses_pytest {
                    "pytest"
                } else {
                    "python -m unittest"
                }
                .to_owned(),
            ),
        });
    }
    if exists(root, "go.mod") {
        stacks.push(DetectedStack {
            language: "Go",
            manifest: "go.mod",
            test_command: Some("go test ./...".to_owned()),
        });
    }
    stacks
}

/// Skill folders are named by convention in lower-case words; anything else is not echoed.
fn is_skill_name(name: &str) -> bool {
    name.len() <= 64
        && name.split(['-', '_']).all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

fn skill_library(
    base: &Path,
    relative: &str,
    label: &'static str,
    scope: Scope,
) -> Option<SkillLibrary> {
    let dir = base.join(relative);
    let names: Vec<String> = fsx::entries(base, &dir)
        .ok()?
        .into_iter()
        .filter(|(name, kind)| {
            *kind == Kind::Dir
                && is_skill_name(name)
                && matches!(
                    fsx::kind(base, &dir.join(name).join("SKILL.md")),
                    Ok(Some(Kind::File))
                )
        })
        .map(|(name, _)| name)
        .collect();
    (!names.is_empty()).then(|| SkillLibrary {
        label,
        scope,
        skill_count: names.len(),
        skills: names.into_iter().take(MAX_LISTED_SKILLS).collect(),
    })
}

fn detect_skill_libraries(root: &Path, env: &ProbeEnv) -> Vec<SkillLibrary> {
    let project = [
        (".agents/skills", "Project skills"),
        (".claude/skills", "Project skills for Claude Code"),
    ];
    let personal = [
        (".claude/skills", "Your Claude Code skills"),
        (".gemini/config/skills", "Your Gemini CLI skills"),
        (".config/superpowers/skills", "Your Superpowers skills"),
    ];
    let mut libraries: Vec<SkillLibrary> = project
        .iter()
        .filter_map(|(dir, label)| skill_library(root, dir, label, Scope::Project))
        .collect();
    if let Some(home) = &env.home {
        libraries.extend(
            personal
                .iter()
                .filter_map(|(dir, label)| skill_library(home, dir, label, Scope::Personal)),
        );
    }
    libraries
}

/// Up to three skills whose names mention one of `keywords`, earlier keywords first.
fn skills_for(libraries: &[SkillLibrary], keywords: &[&str]) -> Vec<String> {
    let mut picked: Vec<String> = Vec::new();
    for keyword in keywords {
        let mut matches: Vec<&String> = libraries
            .iter()
            .flat_map(|library| &library.skills)
            .filter(|name| name.contains(keyword) && !picked.contains(name))
            .collect();
        matches.sort();
        matches.dedup();
        for name in matches {
            if picked.len() == MAX_ROLE_SKILLS {
                return picked;
            }
            picked.push(name.clone());
        }
    }
    picked
}

fn specs_summary(formats: &[DetectedSpecFormat]) -> String {
    if formats.is_empty() {
        return "No spec folder yet. Dave starts one with your first change.".to_owned();
    }
    let found: Vec<String> = formats
        .iter()
        .map(|detected| {
            let noun = if detected.item_count == 1 {
                "item"
            } else {
                "items"
            };
            format!("{} ({} {noun})", detected.label, detected.item_count)
        })
        .collect();
    format!(
        "Found {}. Existing specs stay where they are and are shown read-only.",
        found.join(", ")
    )
}

fn blueprint(
    tools: &[DetectedTool],
    stacks: &[DetectedStack],
    libraries: &[SkillLibrary],
    formats: &[DetectedSpecFormat],
) -> OrgBlueprint {
    let installed = |spec: &&ToolSpec| {
        tools
            .iter()
            .any(|tool| tool.id == spec.id && tool.installed)
    };
    let builder = TOOLS
        .iter()
        .filter(|spec| spec.kind == ToolKind::CodingCli)
        .find(installed);
    // An independent review needs a tool from a different maker than the one that wrote the code.
    let reviewer = builder.and_then(|builder| {
        TOOLS
            .iter()
            .filter(|spec| spec.kind != ToolKind::Editor && spec.maker != builder.maker)
            .find(installed)
    });
    const INSTALL_FIRST: &str =
        "Install a coding tool such as Claude Code, Codex CLI, or Gemini CLI to get started.";

    let test_note = stacks
        .iter()
        .find_map(|stack| stack.test_command.as_deref())
        .map(|command| format!(" Checks its work with `{command}`."))
        .unwrap_or_default();
    let language_keywords: Vec<String> = stacks
        .iter()
        .map(|stack| stack.language.to_ascii_lowercase())
        .collect();
    let mut builder_keywords = vec!["test", "tdd", "debug", "refactor"];
    builder_keywords.extend(language_keywords.iter().map(String::as_str));

    OrgBlueprint {
        headline: "Recommended setup for this repository",
        roles: vec![
            BlueprintRole {
                slot: RoleSlot::CoArchitect,
                title: "Co-Architect Dave",
                summary: "Scopes the work with you and writes the spec before any code changes."
                    .to_owned(),
                tool: builder.map(|spec| spec.label),
                ready: builder.is_some(),
                skills: skills_for(libraries, &["spec", "plan", "brainstorm", "architect", "design"]),
                next_step: builder.is_none().then_some(INSTALL_FIRST),
            },
            BlueprintRole {
                slot: RoleSlot::Builder,
                title: "Isolated Worktree Builder",
                summary: format!(
                    "Builds each change in its own copy of the repository, so your working files stay untouched.{test_note}"
                ),
                tool: builder.map(|spec| spec.label),
                ready: builder.is_some(),
                skills: skills_for(libraries, &builder_keywords),
                next_step: builder.is_none().then_some(INSTALL_FIRST),
            },
            BlueprintRole {
                slot: RoleSlot::Reviewer,
                title: "Cross-Vendor Rival Reviewer",
                summary: "Checks every change with a tool from a different maker than the one that wrote it."
                    .to_owned(),
                tool: reviewer.map(|spec| spec.label),
                ready: reviewer.is_some(),
                skills: skills_for(libraries, &["review", "security", "audit", "verif"]),
                next_step: reviewer.is_none().then_some(if builder.is_some() {
                    "Add a second coding tool from a different maker for an independent review."
                } else {
                    INSTALL_FIRST
                }),
            },
            BlueprintRole {
                slot: RoleSlot::Specs,
                title: "Detected Repo Specs",
                summary: specs_summary(formats),
                tool: None,
                ready: true,
                skills: Vec::new(),
                next_step: None,
            },
        ],
        cost_note: "$0 added markup. You bring your own accounts and pay your provider directly.",
        launch_prompt: "Why don't we try it out \u{2014} what do you want to build right now?",
    }
}

/// Probes with explicit inputs. See the module documentation for exactly what is read.
pub fn interrogate_with(repo_root: &Path, env: &ProbeEnv) -> SetupReport {
    let tools: Vec<DetectedTool> = TOOLS
        .iter()
        .map(|spec| DetectedTool {
            id: spec.id,
            label: spec.label,
            kind: spec.kind,
            installed: on_path(env, spec.binary),
        })
        .collect();
    let stacks = detect_stacks(repo_root);
    let skill_libraries = detect_skill_libraries(repo_root, env);
    let view = load_workspace_view(repo_root);
    let spec_formats: Vec<DetectedSpecFormat> = view
        .formats
        .iter()
        .map(|format| DetectedSpecFormat {
            format: *format,
            label: format.label(),
            item_count: view
                .items
                .iter()
                .filter(|item| item.format == *format)
                .count(),
        })
        .collect();
    SetupReport {
        blueprint: blueprint(&tools, &stacks, &skill_libraries, &spec_formats),
        tools,
        stacks,
        skill_libraries,
        spec_formats,
    }
}

/// Probes the local setup for `repo_root` using this process's `PATH` and `HOME`.
pub fn interrogate_local_setup(repo_root: &Path) -> SetupReport {
    interrogate_with(repo_root, &ProbeEnv::from_process())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skill_names_must_be_plain_lower_case_words() {
        for good in ["rust-testing", "tdd", "code_review", "v2-planner"] {
            assert!(is_skill_name(good), "{good}");
        }
        for bad in [
            "",
            "Rust",
            "a b",
            "a--b",
            "-a",
            "a/b",
            "é",
            "name.with.dots",
            &"x".repeat(65),
        ] {
            assert!(!is_skill_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn role_skills_prefer_earlier_keywords_and_cap_at_three() {
        let library = |skills: &[&str]| SkillLibrary {
            label: "Project skills",
            scope: Scope::Project,
            skill_count: skills.len(),
            skills: skills.iter().map(|s| (*s).to_owned()).collect(),
        };
        let libraries = [
            library(&["zeta-review", "writing-plans", "spec-writer"]),
            library(&[
                "alpha-review",
                "spec-writer",
                "security-audit",
                "brainstorm",
            ]),
        ];
        assert_eq!(
            skills_for(&libraries, &["spec", "plan", "brainstorm"]),
            ["spec-writer", "writing-plans", "brainstorm"]
        );
        assert_eq!(
            skills_for(&libraries, &["review", "security", "audit"]),
            ["alpha-review", "zeta-review", "security-audit"]
        );
        assert!(skills_for(&libraries, &["nothing"]).is_empty());
    }
}
