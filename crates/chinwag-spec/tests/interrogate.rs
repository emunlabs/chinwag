// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! The setup interrogator: what it detects, what it recommends, and what it must never
//! read, write, or repeat.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use chinwag_spec::interrogate::{RoleSlot, Scope, ToolKind};
use chinwag_spec::{
    OpenSpecRepo, ProbeEnv, SetupReport, SpecFormat, interrogate_local_setup, interrogate_with,
};

fn write(root: &Path, relative: &str, content: &str) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn program(dir: &Path, name: &str, mode: u32) {
    write(dir, name, "#!/bin/sh\nexit 0\n");
    fs::set_permissions(dir.join(name), fs::Permissions::from_mode(mode)).unwrap();
}

fn snapshot(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn visit(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if path.is_dir() {
                out.insert(format!("{relative}/"), Vec::new());
                visit(root, &path, out);
            } else {
                out.insert(relative, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    visit(root, root, &mut out);
    out
}

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    repo: PathBuf,
    env: ProbeEnv,
}

/// A machine with two coding tools and a local runtime, personal and project skills, and a
/// polyglot repository that already uses OpenSpec and Spec Kit.
fn full_fixture() -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().to_path_buf();
    let (bin, other_bin, home, repo) = (
        root.join("bin"),
        root.join("opt/bin"),
        root.join("home"),
        root.join("repo"),
    );

    program(&bin, "claude", 0o755);
    program(&other_bin, "codex", 0o755);
    program(&other_bin, "ollama", 0o700);
    program(&bin, "gemini", 0o644);
    fs::create_dir_all(bin.join("cursor")).unwrap();

    write(
        &home,
        ".claude/skills/spec-writer/SKILL.md",
        "SKILL-BODY-CANARY\n",
    );
    write(&home, ".claude/skills/code-review/SKILL.md", "x\n");
    write(&home, ".claude/skills/Bad Name/SKILL.md", "x\n");
    write(&home, ".claude/skills/no-skill-file/README.md", "x\n");
    write(
        &home,
        ".claude/settings.json",
        "{\"token\": \"TOKEN-CANARY\"}\n",
    );
    write(&home, ".gemini/config/skills/rust-testing/SKILL.md", "x\n");
    write(&home, ".ssh/id_ed25519", "PRIVATE-KEY-CANARY\n");

    write(&repo, "Cargo.toml", "[package]\nname = \"demo\"\n");
    write(
        &repo,
        "package.json",
        "{\"name\": \"demo\", \"scripts\": {\"test\": \"vitest run\"}}\n",
    );
    write(&repo, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    write(&repo, "tsconfig.json", "{}\n");
    write(
        &repo,
        "pyproject.toml",
        "[tool.pytest.ini_options]\naddopts = \"-q\"\n",
    );
    write(&repo, "go.mod", "module example.invalid/demo\n");
    write(&repo, ".env", "API_KEY=ENV-FILE-CANARY\n");
    write(&repo, ".agents/skills/tdd-loop/SKILL.md", "x\n");
    write(&repo, ".agents/skills/security-audit/SKILL.md", "x\n");
    write(&repo, ".specify/memory/constitution.md", "# Constitution\n");
    write(
        &repo,
        "specs/001-search/spec.md",
        "# Feature Specification: Search\n",
    );
    OpenSpecRepo::init(&repo).unwrap();
    write(
        &repo,
        "openspec/specs/auth/spec.md",
        "# Auth\n\n## Purpose\nSign-in.\n\n## Requirements\n\n### Requirement: Login\nThe system SHALL sign users in.\n",
    );

    let env = ProbeEnv {
        path_dirs: vec![root.join("missing"), bin, other_bin],
        home: Some(home),
    };
    Fixture {
        _temp: temp,
        root,
        repo,
        env,
    }
}

fn role(report: &SetupReport, slot: RoleSlot) -> &chinwag_spec::interrogate::BlueprintRole {
    report
        .blueprint
        .roles
        .iter()
        .find(|role| role.slot == slot)
        .unwrap()
}

#[test]
fn detects_tools_stacks_skills_and_spec_formats() {
    let fixture = full_fixture();
    let report = interrogate_with(&fixture.repo, &fixture.env);

    assert_eq!(
        report
            .tools
            .iter()
            .map(|t| (t.id, t.label, t.kind, t.installed))
            .collect::<Vec<_>>(),
        [
            ("claude_code", "Claude Code", ToolKind::CodingCli, true),
            ("codex_cli", "Codex CLI", ToolKind::CodingCli, true),
            ("gemini_cli", "Gemini CLI", ToolKind::CodingCli, false),
            ("cursor", "Cursor", ToolKind::Editor, false),
            ("vs_code", "VS Code", ToolKind::Editor, false),
            ("ollama", "Ollama", ToolKind::LocalRuntime, true),
        ]
    );
    assert_eq!(
        report
            .stacks
            .iter()
            .map(|s| (s.language, s.manifest, s.test_command.as_deref()))
            .collect::<Vec<_>>(),
        [
            ("Rust", "Cargo.toml", Some("cargo test")),
            ("TypeScript", "package.json", Some("pnpm test")),
            ("Python", "pyproject.toml", Some("pytest")),
            ("Go", "go.mod", Some("go test ./...")),
        ]
    );
    assert_eq!(
        report
            .skill_libraries
            .iter()
            .map(|l| (l.label, l.scope, l.skill_count, l.skills.clone()))
            .collect::<Vec<_>>(),
        [
            (
                "Project skills",
                Scope::Project,
                2,
                vec!["security-audit".to_owned(), "tdd-loop".to_owned()]
            ),
            (
                "Your Claude Code skills",
                Scope::Personal,
                2,
                vec!["code-review".to_owned(), "spec-writer".to_owned()]
            ),
            (
                "Your Gemini CLI skills",
                Scope::Personal,
                1,
                vec!["rust-testing".to_owned()]
            ),
        ]
    );
    assert_eq!(
        report
            .spec_formats
            .iter()
            .map(|f| (f.format, f.label, f.item_count))
            .collect::<Vec<_>>(),
        [
            (SpecFormat::OpenSpec, "OpenSpec", 1),
            (SpecFormat::SpecKit, "Spec Kit", 1)
        ]
    );
}

#[test]
fn recommends_a_four_role_blueprint_from_what_is_installed() {
    let fixture = full_fixture();
    let report = interrogate_with(&fixture.repo, &fixture.env);
    let blueprint = &report.blueprint;

    assert_eq!(blueprint.headline, "Recommended setup for this repository");
    assert_eq!(
        blueprint
            .roles
            .iter()
            .map(|r| (r.slot, r.title, r.tool, r.ready))
            .collect::<Vec<_>>(),
        [
            (
                RoleSlot::CoArchitect,
                "Co-Architect Dave",
                Some("Claude Code"),
                true
            ),
            (
                RoleSlot::Builder,
                "Isolated Worktree Builder",
                Some("Claude Code"),
                true
            ),
            (
                RoleSlot::Reviewer,
                "Cross-Vendor Rival Reviewer",
                Some("Codex CLI"),
                true
            ),
            (RoleSlot::Specs, "Detected Repo Specs", None, true),
        ]
    );
    assert!(blueprint.roles.iter().all(|r| r.next_step.is_none()));
    assert_eq!(role(&report, RoleSlot::CoArchitect).skills, ["spec-writer"]);
    assert_eq!(
        role(&report, RoleSlot::Builder).skills,
        ["rust-testing", "tdd-loop"]
    );
    assert_eq!(
        role(&report, RoleSlot::Reviewer).skills,
        ["code-review", "security-audit"]
    );
    assert_eq!(
        role(&report, RoleSlot::Builder).summary,
        "Builds each change in its own copy of the repository, so your working files stay untouched. Checks its work with `cargo test`."
    );
    assert_eq!(
        role(&report, RoleSlot::Specs).summary,
        "Found OpenSpec (1 item), Spec Kit (1 item). Existing specs stay where they are and are shown read-only."
    );
    assert_eq!(
        blueprint.cost_note,
        "$0 added markup. You bring your own accounts and pay your provider directly."
    );
    assert_eq!(
        blueprint.launch_prompt,
        "Why don't we try it out \u{2014} what do you want to build right now?"
    );
}

#[test]
fn empty_machine_gets_next_steps_instead_of_tools() {
    let temp = tempfile::tempdir().unwrap();
    let report = interrogate_with(temp.path(), &ProbeEnv::default());

    assert!(report.tools.iter().all(|tool| !tool.installed));
    assert_eq!(report.tools.len(), 6);
    assert!(
        report.stacks.is_empty()
            && report.skill_libraries.is_empty()
            && report.spec_formats.is_empty()
    );
    let install =
        "Install a coding tool such as Claude Code, Codex CLI, or Gemini CLI to get started.";
    assert_eq!(
        report
            .blueprint
            .roles
            .iter()
            .map(|r| (r.tool, r.ready, r.next_step))
            .collect::<Vec<_>>(),
        [
            (None, false, Some(install)),
            (None, false, Some(install)),
            (None, false, Some(install)),
            (None, true, None),
        ]
    );
    assert_eq!(
        role(&report, RoleSlot::Specs).summary,
        "No spec folder yet. Dave starts one with your first change."
    );
}

#[test]
fn reviewer_must_come_from_a_different_maker_than_the_builder() {
    let temp = tempfile::tempdir().unwrap();
    let bin = temp.path().join("bin");
    let env = ProbeEnv {
        path_dirs: vec![bin.clone()],
        home: None,
    };

    program(&bin, "codex", 0o755);
    let alone = interrogate_with(temp.path(), &env);
    assert_eq!(role(&alone, RoleSlot::Builder).tool, Some("Codex CLI"));
    let reviewer = role(&alone, RoleSlot::Reviewer);
    assert_eq!((reviewer.tool, reviewer.ready), (None, false));
    assert_eq!(
        reviewer.next_step,
        Some("Add a second coding tool from a different maker for an independent review.")
    );

    program(&bin, "code", 0o755);
    let with_editor = interrogate_with(temp.path(), &env);
    assert_eq!(
        role(&with_editor, RoleSlot::Reviewer).tool,
        None,
        "an editor is not a reviewer"
    );

    program(&bin, "ollama", 0o755);
    let with_local = interrogate_with(temp.path(), &env);
    assert_eq!(role(&with_local, RoleSlot::Reviewer).tool, Some("Ollama"));

    program(&bin, "gemini", 0o755);
    let with_second = interrogate_with(temp.path(), &env);
    assert_eq!(
        role(&with_second, RoleSlot::Builder).tool,
        Some("Codex CLI")
    );
    assert_eq!(
        role(&with_second, RoleSlot::Reviewer).tool,
        Some("Gemini CLI")
    );
}

#[test]
fn stack_details_follow_the_manifests() {
    let temp = tempfile::tempdir().unwrap();
    let stacks = |root: &Path| interrogate_with(root, &ProbeEnv::default()).stacks;

    write(temp.path(), "package.json", "{\"name\": \"x\"}\n");
    write(temp.path(), "pyproject.toml", "[project]\nname = \"x\"\n");
    assert_eq!(
        stacks(temp.path())
            .iter()
            .map(|s| (s.language, s.test_command.clone()))
            .collect::<Vec<_>>(),
        [
            ("JavaScript", None),
            ("Python", Some("python -m unittest".to_owned()))
        ]
    );

    write(
        temp.path(),
        "package.json",
        "{\"scripts\": {\"test\": \"jest\"}}\n",
    );
    assert_eq!(
        stacks(temp.path())[0].test_command.as_deref(),
        Some("npm test")
    );
    write(temp.path(), "yarn.lock", "");
    assert_eq!(
        stacks(temp.path())[0].test_command.as_deref(),
        Some("yarn test")
    );
    write(temp.path(), "package.json", "this is not json");
    assert_eq!(stacks(temp.path())[0].test_command, None);
}

#[test]
fn relative_path_entries_are_not_searched() {
    let temp = tempfile::tempdir().unwrap();
    let bin = fs::canonicalize(temp.path()).unwrap().join("bin");
    program(&bin, "claude", 0o755);

    let depth = std::env::current_dir().unwrap().components().count();
    let relative = PathBuf::from("../".repeat(depth)).join(bin.strip_prefix("/").unwrap());
    assert!(relative.is_relative());
    assert!(
        relative.join("claude").is_file(),
        "the fixture must resolve from the current directory"
    );

    let found = |dirs: Vec<PathBuf>| {
        interrogate_with(
            temp.path(),
            &ProbeEnv {
                path_dirs: dirs,
                home: None,
            },
        )
        .tools[0]
            .installed
    };
    assert!(!found(vec![relative]));
    assert!(!found(vec![PathBuf::new()]));
    assert!(found(vec![bin]));
}

#[test]
fn probing_changes_nothing_on_disk() {
    let fixture = full_fixture();
    let before = snapshot(&fixture.root);
    let _ = interrogate_with(&fixture.repo, &fixture.env);
    let _ = interrogate_with(&fixture.repo, &fixture.env);
    assert_eq!(snapshot(&fixture.root), before);
}

#[test]
fn report_carries_no_paths_secrets_or_file_contents() {
    let fixture = full_fixture();
    let json = serde_json::to_string(&interrogate_with(&fixture.repo, &fixture.env)).unwrap();
    for forbidden in [
        fixture.root.to_string_lossy().as_ref(),
        "ENV-FILE-CANARY",
        "TOKEN-CANARY",
        "PRIVATE-KEY-CANARY",
        "SKILL-BODY-CANARY",
        "API_KEY",
        "id_ed25519",
        "settings.json",
        "Bad Name",
        "vitest",
        "/bin",
        "/home",
    ] {
        assert!(
            !json.contains(forbidden),
            "report must not contain {forbidden:?}"
        );
    }
}

/// The banned customer-copy lists of `crates/chinwag-cli/tests/ui_v4_zero_jargon.rs`.
fn assert_zero_customer_jargon(surface: &str, text: &str) {
    let lower = text.to_ascii_lowercase();
    let forbidden_substrings = [
        concat!("inception/", "mercury-3"),
        concat!("mercury", "-3"),
        concat!("mercury", " 3"),
        concat!("vercel-ai", "-gateway"),
        concat!("cloud", "flareos-ai"),
        concat!("clef", "-flash"),
        concat!("clair", "ic"),
        concat!("deep", "seek"),
        concat!("claude-", "fable"),
        concat!("opus", " 5"),
        concat!("gpt-", "6"),
        concat!("gr", "ok"),
        concat!("recursive ", "flint"),
        concat!("state.", "crdb"),
        concat!("cr", "sqlite"),
        concat!("cr-", "sqlite"),
        concat!("ed25", "519"),
        concat!("bbs", "+"),
        concat!("cp-", "omp"),
        concat!("a.", "509"),
        concat!("gemini", "-pm"), // adr-014-allow: negative-sanitizer-test
        concat!("work", "horse"), // adr-014-allow: negative-sanitizer-test
        concat!("alis", "tair"),  // adr-014-allow: negative-sanitizer-test
        concat!("eagle", "-eye"),
        concat!("house", "keeping"),
        concat!("infra", "jr"),    // adr-014-allow: negative-sanitizer-test
        concat!("mac ", "studio"), // adr-014-allow: negative-sanitizer-test
    ];
    for pattern in forbidden_substrings {
        assert!(
            !lower.contains(pattern),
            "{surface}: found forbidden substring '{pattern}'"
        );
    }
    let forbidden_tokens = [
        concat!("cr", "db"),
        concat!("le", "ann"),
        concat!("hp", "ke"),
        concat!("fl", "int"),
        concat!("cl", "ef"),
        concat!("fa", "ble"),
        concat!("do", "ra"),
        concat!("ss", "e"),
    ];
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_') {
        assert!(
            !forbidden_tokens.contains(&token),
            "{surface}: found forbidden token '{token}'"
        );
    }
}

#[test]
fn every_report_shape_is_free_of_internal_jargon_and_timing_claims() {
    let fixture = full_fixture();
    let empty = tempfile::tempdir().unwrap();
    let single = tempfile::tempdir().unwrap();
    program(&single.path().join("bin"), "gemini", 0o755);
    let reports = [
        ("full", interrogate_with(&fixture.repo, &fixture.env)),
        (
            "empty",
            interrogate_with(empty.path(), &ProbeEnv::default()),
        ),
        (
            "single tool",
            interrogate_with(
                single.path(),
                &ProbeEnv {
                    path_dirs: vec![single.path().join("bin")],
                    home: None,
                },
            ),
        ),
    ];
    for (name, report) in &reports {
        let json = serde_json::to_string_pretty(report).unwrap();
        assert_zero_customer_jargon(name, &json);
        let lower = json.to_ascii_lowercase();
        for timing in ["ms\"", " ms ", "millisecond", " seconds", "instantly"] {
            assert!(
                !lower.contains(timing),
                "{name}: quoted timing claim {timing:?}"
            );
        }
        assert!(
            !json.contains("https://") && !json.contains("http://"),
            "{name}: no links"
        );
    }
}

#[test]
fn the_jargon_gate_itself_rejects_internal_names() {
    for leaked in [
        concat!("stored in state.", "crdb"),
        concat!("ask work", "horse"), // adr-014-allow: negative-sanitizer-test
        concat!("via ", "ss", "e stream"),
    ] {
        let caught = std::panic::catch_unwind(|| assert_zero_customer_jargon("probe", leaked));
        assert!(caught.is_err(), "the gate must reject {leaked:?}");
    }
}

#[test]
fn report_json_shape_is_stable_for_the_workbench() {
    let fixture = full_fixture();
    let json = serde_json::to_value(interrogate_with(&fixture.repo, &fixture.env)).unwrap();
    assert_eq!(json["tools"][0]["id"], "claude_code");
    assert_eq!(json["tools"][0]["kind"], "coding_cli");
    assert_eq!(json["tools"][5]["kind"], "local_runtime");
    assert_eq!(json["stacks"][1]["test_command"], "pnpm test");
    assert_eq!(json["skill_libraries"][0]["scope"], "project");
    assert_eq!(json["spec_formats"][1]["format"], "spec_kit");
    assert_eq!(json["blueprint"]["roles"][0]["slot"], "co_architect");
    assert_eq!(json["blueprint"]["roles"][2]["tool"], "Codex CLI");
    assert_eq!(json["blueprint"]["roles"].as_array().unwrap().len(), 4);
    let mut keys: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    // Feature unification may enable serde_json/preserve_order. Check the
    // complete field set independently of the object's iteration order.
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "blueprint",
            "skill_libraries",
            "spec_formats",
            "stacks",
            "tools"
        ]
    );
}

#[test]
fn process_probe_reads_only_path_and_home() {
    let env = ProbeEnv::from_process();
    let expected_path: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default();
    assert_eq!(env.path_dirs, expected_path);
    assert_eq!(env.home, std::env::var_os("HOME").map(PathBuf::from));

    let temp = tempfile::tempdir().unwrap();
    let report = interrogate_local_setup(temp.path());
    assert_eq!(report.tools.len(), 6);
    assert_eq!(report.blueprint.roles.len(), 4);
}
