// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! End-to-end behaviour of the OpenSpec engine on real directories.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use chinwag_spec::merge::{MergeCounts, MergeError};
use chinwag_spec::repo::SpecUpdate;
use chinwag_spec::schema::ArtifactState;
use chinwag_spec::{
    ArchiveOptions, CalendarDate, ChangeFile, Level, NewChange, OpenSpecRepo, SpecError,
};

const AUTH_SPEC: &str = "# Auth Specification\n\n## Purpose\nLets people sign in and stay signed in across visits to the product.\n\n## Requirements\n\n### Requirement: User login\nThe system SHALL let a registered user sign in.\n\n#### Scenario: Valid credentials\n- **WHEN** valid credentials are submitted\n- **THEN** a session starts\n\n### Requirement: Session expiry\nSessions MUST expire after inactivity.\n\n#### Scenario: Idle session\n- **WHEN** the session is idle\n- **THEN** the user signs in again\n\n### Requirement: Legacy tokens\nThe system SHALL accept legacy tokens.\n\n#### Scenario: Legacy token\n- **WHEN** a legacy token is presented\n- **THEN** it is accepted\n";

const AUTH_DELTA: &str = "## ADDED Requirements\n\n### Requirement: Single sign-on\nThe system SHALL support single sign-on.\n\n#### Scenario: SSO redirect\n- **WHEN** the user chooses SSO\n- **THEN** they are redirected to their identity provider\n\n## MODIFIED Requirements\n\n### Requirement: Session expiry\nSessions MUST expire after 30 minutes of inactivity.\n\n#### Scenario: Idle session\n- **WHEN** the session is idle for 30 minutes\n- **THEN** the user signs in again\n\n## REMOVED Requirements\n\n### Requirement: Legacy tokens\n**Reason**: Replaced by single sign-on\n**Migration**: Sign in again to receive a new session\n\n## RENAMED Requirements\n\n- FROM: `### Requirement: User login`\n- TO: `### Requirement: Account sign-in`\n";

const AUTH_MERGED: &str = "# Auth Specification\n\n## Purpose\nLets people sign in and stay signed in across visits to the product.\n\n## Requirements\n\n### Requirement: Account sign-in\nThe system SHALL let a registered user sign in.\n\n#### Scenario: Valid credentials\n- **WHEN** valid credentials are submitted\n- **THEN** a session starts\n\n### Requirement: Session expiry\nSessions MUST expire after 30 minutes of inactivity.\n\n#### Scenario: Idle session\n- **WHEN** the session is idle for 30 minutes\n- **THEN** the user signs in again\n\n### Requirement: Single sign-on\nThe system SHALL support single sign-on.\n\n#### Scenario: SSO redirect\n- **WHEN** the user chooses SSO\n- **THEN** they are redirected to their identity provider\n";

const AUDIT_DELTA: &str = "## Purpose\n\nKeeps a durable record of who signed in and when, for later review.\n\n## ADDED Requirements\n\n### Requirement: Sign-in record\nThe system SHALL record every sign-in.\n\n#### Scenario: Successful sign-in\n- **WHEN** a user signs in\n- **THEN** an entry with the user and time is stored\n";

const AUDIT_CREATED: &str = "# audit/log Specification\n\n## Purpose\nKeeps a durable record of who signed in and when, for later review.\n\n## Requirements\n\n### Requirement: Sign-in record\nThe system SHALL record every sign-in.\n\n#### Scenario: Successful sign-in\n- **WHEN** a user signs in\n- **THEN** an entry with the user and time is stored\n";

const TASKS_DONE: &str = "# Tasks\n\n## 1. Build\n\n- [x] 1.1 Add SSO redirect and verify the redirect test passes\n- [x] 1.2 Remove legacy tokens and verify sign-in still works\n";
const TASKS_OPEN: &str = "# Tasks\n\n## 1. Build\n\n- [x] 1.1 Add SSO redirect\n- [ ] 1.2 Remove legacy tokens\n- [ ] 1.3 Update docs\n";

fn date() -> CalendarDate {
    CalendarDate::new(2026, 11, 14).unwrap()
}

fn write(root: &Path, relative: &str, content: &str) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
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

fn new_change(skip_specs: bool) -> NewChange {
    NewChange {
        created: date(),
        goal: None,
        skip_specs,
    }
}

/// A repository with the auth spec and a complete `add-sso` change touching two capabilities.
fn repo_with_sso_change(root: &Path, tasks: &str) -> OpenSpecRepo {
    let repo = OpenSpecRepo::init(root).unwrap();
    write(root, "openspec/specs/auth/spec.md", AUTH_SPEC);
    repo.create_change("add-sso", &new_change(false)).unwrap();
    repo.write_change_file(
        "add-sso",
        ChangeFile::Proposal,
        "# Proposal\n\n## Why\nPeople want SSO.\n",
    )
    .unwrap();
    repo.write_change_file(
        "add-sso",
        ChangeFile::Design,
        "# Design\n\nUse the identity provider.\n",
    )
    .unwrap();
    repo.write_change_file("add-sso", ChangeFile::Tasks, tasks)
        .unwrap();
    repo.write_change_file("add-sso", ChangeFile::SpecDelta("auth"), AUTH_DELTA)
        .unwrap();
    repo.write_change_file("add-sso", ChangeFile::SpecDelta("audit/log"), AUDIT_DELTA)
        .unwrap();
    repo
}

#[test]
fn init_creates_the_layout_and_is_idempotent() {
    let temp = tempfile::tempdir().unwrap();
    assert!(matches!(
        OpenSpecRepo::open(temp.path()),
        Err(SpecError::NotInitialized(_))
    ));

    let repo = OpenSpecRepo::init(temp.path()).unwrap();
    assert_eq!(
        snapshot(temp.path()).keys().cloned().collect::<Vec<_>>(),
        [
            "openspec/",
            "openspec/changes/",
            "openspec/changes/archive/",
            "openspec/config.yaml",
            "openspec/specs/",
        ]
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("openspec/config.yaml")).unwrap(),
        "schema: \"spec-driven\"\n"
    );
    assert_eq!(repo.config().unwrap().schema, "spec-driven");

    write(
        temp.path(),
        "openspec/config.yaml",
        "schema: spec-driven\ncontext: |\n  Keep me.\n",
    );
    let before = snapshot(temp.path());
    let reopened = OpenSpecRepo::init(temp.path()).unwrap();
    assert_eq!(snapshot(temp.path()), before);
    assert_eq!(
        reopened.config().unwrap().context.as_deref(),
        Some("Keep me.\n")
    );
    assert!(OpenSpecRepo::open(temp.path()).is_ok());
}

#[test]
fn change_moves_through_the_spec_driven_artifacts() {
    let temp = tempfile::tempdir().unwrap();
    let repo = OpenSpecRepo::init(temp.path()).unwrap();
    let states = |repo: &OpenSpecRepo| -> Vec<(String, ArtifactState)> {
        repo.load_change("add-login")
            .unwrap()
            .artifacts
            .into_iter()
            .map(|a| (a.id, a.state))
            .collect()
    };
    let expect = |pairs: [(&str, ArtifactState); 4]| -> Vec<(String, ArtifactState)> {
        pairs
            .into_iter()
            .map(|(id, state)| (id.to_owned(), state))
            .collect()
    };
    use ArtifactState::{Blocked, Done, Ready};

    let created = repo.create_change("add-login", &new_change(false)).unwrap();
    assert_eq!(created.slug, "add-login");
    assert_eq!(created.metadata.schema, "spec-driven");
    assert_eq!(created.metadata.created, Some(date()));
    assert_eq!(
        fs::read_to_string(
            temp.path()
                .join("openspec/changes/add-login/.openspec.yaml")
        )
        .unwrap(),
        "schema: \"spec-driven\"\ncreated: 2026-11-14\n"
    );
    assert_eq!(
        states(&repo),
        expect([
            ("proposal", Ready),
            ("specs", Blocked),
            ("design", Blocked),
            ("tasks", Blocked)
        ])
    );

    repo.write_change_file("add-login", ChangeFile::Proposal, "# Proposal\n")
        .unwrap();
    assert_eq!(
        states(&repo),
        expect([
            ("proposal", Done),
            ("specs", Ready),
            ("design", Ready),
            ("tasks", Blocked)
        ])
    );

    repo.write_change_file("add-login", ChangeFile::SpecDelta("auth"), AUDIT_DELTA)
        .unwrap();
    repo.write_change_file("add-login", ChangeFile::Design, "# Design\n")
        .unwrap();
    assert_eq!(
        states(&repo),
        expect([
            ("proposal", Done),
            ("specs", Done),
            ("design", Done),
            ("tasks", Ready)
        ])
    );

    repo.write_change_file("add-login", ChangeFile::Tasks, TASKS_OPEN)
        .unwrap();
    let change = repo.load_change("add-login").unwrap();
    assert!(change.artifacts.iter().all(|a| a.state == Done));
    assert_eq!(
        (change.tasks.progress().done, change.tasks.progress().total),
        (1, 3)
    );
    assert_eq!(
        change.files,
        [
            ".openspec.yaml",
            "design.md",
            "proposal.md",
            "specs/auth/spec.md",
            "tasks.md"
        ]
    );

    let summaries = repo.list_changes().unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].capabilities, ["auth"]);
    assert!(matches!(
        repo.create_change("add-login", &new_change(false)),
        Err(SpecError::ChangeExists(_))
    ));
}

#[test]
fn archive_merges_every_delta_kind_and_moves_the_change() {
    let temp = tempfile::tempdir().unwrap();
    let repo = repo_with_sso_change(temp.path(), TASKS_DONE);

    let report = repo.validate_change("add-sso").unwrap();
    assert_eq!(
        report.issues,
        [],
        "the change must validate cleanly, even in strict mode"
    );

    let receipt = repo
        .archive_change("add-sso", date(), ArchiveOptions::default())
        .unwrap();
    assert_eq!(receipt.change, "add-sso");
    assert_eq!(receipt.archived_as, "2026-11-14-add-sso");
    assert_eq!(
        receipt.archive_path,
        "openspec/changes/archive/2026-11-14-add-sso"
    );
    assert_eq!(
        receipt.specs,
        [
            SpecUpdate {
                capability: "audit/log".to_owned(),
                path: "openspec/specs/audit/log/spec.md".to_owned(),
                created: true,
                counts: MergeCounts {
                    added: 1,
                    ..MergeCounts::default()
                },
            },
            SpecUpdate {
                capability: "auth".to_owned(),
                path: "openspec/specs/auth/spec.md".to_owned(),
                created: false,
                counts: MergeCounts {
                    added: 1,
                    modified: 1,
                    removed: 1,
                    renamed: 1
                },
            },
        ]
    );
    assert_eq!(receipt.warnings, Vec::<String>::new());

    let read = |relative: &str| fs::read_to_string(temp.path().join(relative)).unwrap();
    assert_eq!(read("openspec/specs/auth/spec.md"), AUTH_MERGED);
    assert_eq!(read("openspec/specs/audit/log/spec.md"), AUDIT_CREATED);

    assert!(!temp.path().join("openspec/changes/add-sso").exists());
    let archived = "openspec/changes/archive/2026-11-14-add-sso";
    assert_eq!(read(&format!("{archived}/specs/auth/spec.md")), AUTH_DELTA);
    assert_eq!(read(&format!("{archived}/tasks.md")), TASKS_DONE);
    assert_eq!(
        read(&format!("{archived}/.openspec.yaml")),
        "schema: \"spec-driven\"\ncreated: 2026-11-14\n"
    );

    assert!(repo.list_changes().unwrap().is_empty());
    assert_eq!(repo.list_archived().unwrap(), ["2026-11-14-add-sso"]);
    assert_eq!(
        repo.list_specs()
            .unwrap()
            .iter()
            .map(|s| s.capability.as_str())
            .collect::<Vec<_>>(),
        ["audit/log", "auth"]
    );
    assert!(repo.validate_spec("auth").unwrap().is_valid(true));
    assert!(repo.validate_spec("audit/log").unwrap().is_valid(true));
    assert!(
        !snapshot(temp.path())
            .keys()
            .any(|path| path.contains("chinwag-tmp")),
        "no staging files may be left behind"
    );
}

#[test]
fn archive_is_deterministic_and_finishes_an_interrupted_run() {
    let finished = tempfile::tempdir().unwrap();
    repo_with_sso_change(finished.path(), TASKS_DONE)
        .archive_change("add-sso", date(), ArchiveOptions::default())
        .unwrap();

    // Model a run that wrote both specs and stopped before moving the change.
    let interrupted = tempfile::tempdir().unwrap();
    let repo = repo_with_sso_change(interrupted.path(), TASKS_DONE);
    write(
        interrupted.path(),
        "openspec/specs/auth/spec.md",
        AUTH_MERGED,
    );
    write(
        interrupted.path(),
        "openspec/specs/audit/log/spec.md",
        AUDIT_CREATED,
    );

    let receipt = repo
        .archive_change("add-sso", date(), ArchiveOptions::default())
        .unwrap();
    assert_eq!(
        receipt.specs,
        [],
        "already-applied operations must be recognised"
    );
    assert_eq!(snapshot(interrupted.path()), snapshot(finished.path()));

    assert!(matches!(
        repo.archive_change("add-sso", date(), ArchiveOptions::default()),
        Err(SpecError::ChangeNotFound(_))
    ));
}

#[test]
fn refused_archives_leave_the_repository_untouched() {
    // Unfinished tasks.
    let temp = tempfile::tempdir().unwrap();
    let repo = repo_with_sso_change(temp.path(), TASKS_OPEN);
    let before = snapshot(temp.path());
    match repo.archive_change("add-sso", date(), ArchiveOptions::default()) {
        Err(SpecError::IncompleteTasks { slug, remaining }) => {
            assert_eq!((slug.as_str(), remaining), ("add-sso", 2));
        }
        other => panic!("expected IncompleteTasks, got {other:?}"),
    }
    assert_eq!(snapshot(temp.path()), before);

    // A validation error in one capability blocks the other capability's merge too.
    let temp = tempfile::tempdir().unwrap();
    let repo = repo_with_sso_change(temp.path(), TASKS_DONE);
    repo.write_change_file(
        "add-sso",
        ChangeFile::SpecDelta("audit/log"),
        "## ADDED Requirements\n\n### Requirement: Sign-in record\nThe system SHALL record every sign-in.\n",
    )
    .unwrap();
    let before = snapshot(temp.path());
    match repo.archive_change("add-sso", date(), ArchiveOptions::default()) {
        Err(SpecError::ValidationFailed { report, .. }) => {
            assert_eq!(report.count(Level::Error), 1);
            assert_eq!(report.issues[0].code, "requirement.no_scenario");
            assert_eq!(report.issues[0].path, "specs/audit/log/spec.md");
        }
        other => panic!("expected ValidationFailed, got {other:?}"),
    }
    assert_eq!(snapshot(temp.path()), before);

    // A delta that cannot merge into the current spec.
    let temp = tempfile::tempdir().unwrap();
    let repo = repo_with_sso_change(temp.path(), TASKS_DONE);
    repo.write_change_file(
        "add-sso",
        ChangeFile::SpecDelta("auth"),
        "## MODIFIED Requirements\n\n### Requirement: Password reset\nThe system SHALL reset passwords.\n\n#### Scenario: Reset\n- **WHEN** a reset is requested\n- **THEN** an email is sent\n",
    )
    .unwrap();
    let before = snapshot(temp.path());
    let report = repo.validate_change("add-sso").unwrap();
    assert_eq!(report.codes(), ["delta.merge_blocked"]);
    match repo.archive_change("add-sso", date(), ArchiveOptions::default()) {
        Err(SpecError::Merge { capability, source }) => {
            assert_eq!(capability, "auth");
            assert_eq!(
                source,
                MergeError::ModifiedMissing {
                    name: "Password reset".to_owned()
                }
            );
        }
        other => panic!("expected Merge, got {other:?}"),
    }
    assert_eq!(snapshot(temp.path()), before);

    // The archive name is already taken.
    let temp = tempfile::tempdir().unwrap();
    let repo = repo_with_sso_change(temp.path(), TASKS_DONE);
    fs::create_dir_all(
        temp.path()
            .join("openspec/changes/archive/2026-11-14-add-sso"),
    )
    .unwrap();
    let before = snapshot(temp.path());
    assert!(matches!(
        repo.archive_change("add-sso", date(), ArchiveOptions::default()),
        Err(SpecError::ArchiveExists(name)) if name == "2026-11-14-add-sso"
    ));
    assert_eq!(snapshot(temp.path()), before);
}

#[test]
fn modified_delta_that_drops_a_scenario_is_a_validation_error() {
    let temp = tempfile::tempdir().unwrap();
    let repo = repo_with_sso_change(temp.path(), TASKS_DONE);
    repo.write_change_file(
        "add-sso",
        ChangeFile::SpecDelta("auth"),
        "## MODIFIED Requirements\n\n### Requirement: Session expiry\nSessions MUST expire.\n\n#### Scenario: Something else\n- **WHEN** a\n- **THEN** b\n",
    )
    .unwrap();
    let report = repo.validate_change("add-sso").unwrap();
    assert_eq!(report.codes(), ["delta.drops_scenario"]);
    assert!(!report.is_valid(false));
}

#[test]
fn incomplete_tasks_can_be_overridden_and_are_reported() {
    let temp = tempfile::tempdir().unwrap();
    let repo = repo_with_sso_change(temp.path(), TASKS_OPEN);
    let receipt = repo
        .archive_change(
            "add-sso",
            date(),
            ArchiveOptions {
                allow_incomplete_tasks: true,
            },
        )
        .unwrap();
    assert_eq!(receipt.warnings, ["archived with 2 unfinished task(s)"]);
    assert!(
        temp.path()
            .join("openspec/changes/archive/2026-11-14-add-sso/tasks.md")
            .exists()
    );
}

#[test]
fn skip_specs_change_validates_and_archives_without_touching_specs() {
    let temp = tempfile::tempdir().unwrap();
    let repo = OpenSpecRepo::init(temp.path()).unwrap();
    write(temp.path(), "openspec/specs/auth/spec.md", AUTH_SPEC);

    let created = repo.create_change("tidy-build", &new_change(true)).unwrap();
    assert!(created.metadata.skip_specs);
    assert_eq!(
        fs::read_to_string(
            temp.path()
                .join("openspec/changes/tidy-build/.openspec.yaml")
        )
        .unwrap(),
        "schema: \"spec-driven\"\ncreated: 2026-11-14\nskip_specs: true\n"
    );
    repo.write_change_file("tidy-build", ChangeFile::Proposal, "# Proposal\n")
        .unwrap();
    repo.write_change_file("tidy-build", ChangeFile::Design, "# Design\n")
        .unwrap();
    repo.write_change_file(
        "tidy-build",
        ChangeFile::Tasks,
        "- [x] 1.1 Tidy the scripts\n",
    )
    .unwrap();

    let change = repo.load_change("tidy-build").unwrap();
    assert_eq!(
        change
            .artifacts
            .iter()
            .map(|a| (a.id.as_str(), a.state))
            .collect::<Vec<_>>(),
        [
            ("proposal", ArtifactState::Done),
            ("specs", ArtifactState::Skipped),
            ("design", ArtifactState::Done),
            ("tasks", ArtifactState::Done),
        ]
    );
    let report = repo.validate_change("tidy-build").unwrap();
    assert_eq!(report.codes(), ["change.specs_skipped"]);
    assert_eq!(report.issues[0].level, Level::Info);
    assert!(report.is_valid(true));

    let receipt = repo
        .archive_change("tidy-build", date(), ArchiveOptions::default())
        .unwrap();
    assert_eq!(receipt.specs, []);
    assert_eq!(
        fs::read_to_string(temp.path().join("openspec/specs/auth/spec.md")).unwrap(),
        AUTH_SPEC
    );
    assert_eq!(repo.list_archived().unwrap(), ["2026-11-14-tidy-build"]);
}

#[test]
fn hand_written_skip_specs_metadata_is_honoured() {
    let temp = tempfile::tempdir().unwrap();
    let repo = OpenSpecRepo::init(temp.path()).unwrap();
    write(
        temp.path(),
        "openspec/changes/docs-only/.openspec.yaml",
        "schema: spec-driven\ncreated: 2026-02-21\nskip_specs: true\n",
    );
    write(
        temp.path(),
        "openspec/changes/docs-only/proposal.md",
        "# Proposal\n",
    );
    let change = repo.load_change("docs-only").unwrap();
    assert!(change.metadata.skip_specs);
    assert_eq!(change.metadata_problem, None);
    assert_eq!(
        repo.validate_change("docs-only").unwrap().codes(),
        ["change.specs_skipped"]
    );
}

#[test]
fn skip_specs_with_deltas_and_missing_deltas_are_both_errors() {
    let temp = tempfile::tempdir().unwrap();
    let repo = OpenSpecRepo::init(temp.path()).unwrap();

    repo.create_change("contradiction", &new_change(true))
        .unwrap();
    repo.write_change_file("contradiction", ChangeFile::SpecDelta("auth"), AUDIT_DELTA)
        .unwrap();
    let report = repo.validate_change("contradiction").unwrap();
    assert_eq!(report.codes(), ["metadata.skip_specs_conflict"]);
    let before = snapshot(temp.path());
    assert!(matches!(
        repo.archive_change("contradiction", date(), ArchiveOptions::default()),
        Err(SpecError::ValidationFailed { .. })
    ));
    assert_eq!(snapshot(temp.path()), before);

    repo.create_change("no-deltas", &new_change(false)).unwrap();
    repo.write_change_file("no-deltas", ChangeFile::Proposal, "# Proposal\n")
        .unwrap();
    let report = repo.validate_change("no-deltas").unwrap();
    assert_eq!(report.codes(), ["change.no_deltas"]);
    assert!(!report.is_valid(false));
}

#[test]
fn delta_problems_are_reported_with_stable_codes() {
    let temp = tempfile::tempdir().unwrap();
    let repo = OpenSpecRepo::init(temp.path()).unwrap();
    repo.create_change("messy", &new_change(false)).unwrap();
    repo.write_change_file(
        "messy",
        ChangeFile::SpecDelta("auth"),
        "### Requirement: Stray\nThe system SHALL stray.\n\n## ADDED Requirements\n\n### Requirement: Vague\nIt should probably work.\n\n#### Scenario: Only a result\n- **THEN** something happens\n\n### Requirement: Empty\n\n### Requirement: Vague\nThe system SHALL repeat itself.\n\n#### Scenario: Repeat\n- **WHEN** a\n- **THEN** b\n\n## REMOVED Requirements\n\n### Requirement: Old thing\n\n## RENAMED Requirements\n\n- FROM: `### Requirement: Alone`\n",
    )
    .unwrap();
    write(
        temp.path(),
        "openspec/changes/messy/specs/auth/notes.md",
        "## ADDED Requirements\n\n### Requirement: Hidden\nThe system SHALL hide.\n",
    );
    write(
        temp.path(),
        "openspec/changes/messy/specs/spec.md",
        "## ADDED Requirements\n",
    );
    write(
        temp.path(),
        "openspec/changes/messy/specs/empty/spec.md",
        "# Nothing\n",
    );
    write(
        temp.path(),
        "openspec/changes/messy/tasks.md",
        "# Tasks\n\nJust prose.\n",
    );
    write(
        temp.path(),
        "openspec/changes/messy/.openspec.yaml",
        "schema: spec-driven\nskip_spec: true\n",
    );

    let report = repo.validate_change("messy").unwrap();
    assert_eq!(
        report.codes(),
        [
            "metadata.unknown_key",
            "delta.misplaced",
            "delta.wrong_file",
            "delta.requirement_outside_section",
            "delta.unpaired_rename",
            "requirement.not_normative",
            "scenario.incomplete",
            "requirement.empty",
            "requirement.no_scenario",
            "removed.undocumented",
            "delta.conflict",
            "delta.no_sections",
            "tasks.no_checkboxes",
        ]
    );
    let conflict = report
        .issues
        .iter()
        .find(|i| i.code == "delta.conflict")
        .unwrap();
    assert_eq!(
        conflict.message,
        "`Vague` is listed more than once under ADDED"
    );
    assert_eq!(conflict.path, "specs/auth/spec.md");
    assert_eq!(report.count(Level::Error), 7);
    assert_eq!(report.count(Level::Warning), 6);
}

#[test]
fn invalid_metadata_blocks_archive_instead_of_being_ignored() {
    let temp = tempfile::tempdir().unwrap();
    let repo = repo_with_sso_change(temp.path(), TASKS_DONE);
    write(
        temp.path(),
        "openspec/changes/add-sso/.openspec.yaml",
        "schema: spec-driven\nskip_specs: \"true\"\n",
    );
    let change = repo.load_change("add-sso").unwrap();
    assert_eq!(
        change.metadata_problem.as_deref(),
        Some("`skip_specs` must be true or false")
    );
    assert_eq!(
        repo.validate_change("add-sso").unwrap().codes(),
        ["metadata.invalid"]
    );

    write(
        temp.path(),
        "openspec/changes/add-sso/.openspec.yaml",
        "schema: no-such-flow\n",
    );
    let report = repo.validate_change("add-sso").unwrap();
    assert_eq!(report.codes(), ["metadata.invalid"]);
    assert!(
        report.issues[0]
            .message
            .contains("workflow schema `no-such-flow` is not defined")
    );
    assert!(matches!(
        repo.archive_change("add-sso", date(), ArchiveOptions::default()),
        Err(SpecError::ValidationFailed { .. })
    ));
}

#[test]
fn project_schema_overrides_the_built_in_workflow() {
    let temp = tempfile::tempdir().unwrap();
    let repo = OpenSpecRepo::init(temp.path()).unwrap();
    write(temp.path(), "openspec/config.yaml", "schema: lean\n");
    write(
        temp.path(),
        "openspec/schemas/lean/schema.yaml",
        "name: lean\nversion: 1\nartifacts:\n  - id: brief\n    generates: proposal.md\n    requires: []\n  - id: checklist\n    generates: tasks.md\n    requires: [brief]\napply:\n  requires: [checklist]\n  tracks: tasks.md\n",
    );
    assert_eq!(repo.schema("lean").unwrap().name, "lean");
    assert_eq!(repo.schema("spec-driven").unwrap().artifacts.len(), 4);
    assert!(matches!(
        repo.schema("missing"),
        Err(SpecError::SchemaNotFound(_))
    ));
    assert!(matches!(
        repo.schema("../lean"),
        Err(SpecError::SchemaNotFound(_))
    ));

    let change = repo.create_change("quick-fix", &new_change(true)).unwrap();
    assert_eq!(change.metadata.schema, "lean");
    assert_eq!(
        change
            .artifacts
            .iter()
            .map(|a| (a.id.as_str(), a.state))
            .collect::<Vec<_>>(),
        [
            ("brief", ArtifactState::Ready),
            ("checklist", ArtifactState::Blocked)
        ]
    );

    write(
        temp.path(),
        "openspec/schemas/broken/schema.yaml",
        "name: broken\nversion: 1\nartifacts: []\n",
    );
    assert!(matches!(
        repo.schema("broken"),
        Err(SpecError::Schema { .. })
    ));
}

#[test]
fn names_that_would_escape_the_openspec_directory_are_refused() {
    let temp = tempfile::tempdir().unwrap();
    let repo = OpenSpecRepo::init(temp.path().join("repo")).unwrap();
    fs::write(temp.path().join("outside.md"), "outside").unwrap();
    let before = snapshot(temp.path());

    for slug in [
        "../outside",
        "..",
        ".",
        "a/b",
        "/etc",
        "archive",
        ".hidden",
        "",
        "a\\b",
        "a\0b",
    ] {
        assert!(
            matches!(repo.load_change(slug), Err(SpecError::InvalidChangeName(_))),
            "load {slug:?}"
        );
        assert!(
            matches!(
                repo.create_change(slug, &new_change(false)),
                Err(SpecError::InvalidChangeName(_))
            ),
            "create {slug:?}"
        );
        assert!(
            matches!(
                repo.archive_change(slug, date(), ArchiveOptions::default()),
                Err(SpecError::InvalidChangeName(_))
            ),
            "archive {slug:?}"
        );
    }
    for slug in ["Add-Login", "add_login", "add--login", "add login"] {
        assert!(
            matches!(
                repo.create_change(slug, &new_change(false)),
                Err(SpecError::InvalidChangeName(_))
            ),
            "create {slug:?}"
        );
    }

    repo.create_change("real", &new_change(false)).unwrap();
    for capability in [
        "../../outside",
        "..",
        "a/../b",
        "/abs",
        "a//b",
        ".git",
        "a/.env",
        "",
    ] {
        assert!(
            matches!(
                repo.write_change_file("real", ChangeFile::SpecDelta(capability), "x"),
                Err(SpecError::InvalidCapability(_))
            ),
            "write {capability:?}"
        );
        assert!(
            matches!(
                repo.read_spec(capability),
                Err(SpecError::InvalidCapability(_))
            ),
            "read {capability:?}"
        );
    }
    fs::remove_dir_all(temp.path().join("repo/openspec/changes/real")).unwrap();
    assert_eq!(snapshot(temp.path()), before);
}

#[cfg(unix)]
#[test]
fn archive_refuses_to_write_through_a_symlinked_spec_folder() {
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    let outside = temp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let repo = repo_with_sso_change(&root, TASKS_DONE);
    fs::rename(root.join("openspec/specs/auth"), outside.join("auth")).unwrap();
    symlink(outside.join("auth"), root.join("openspec/specs/auth")).unwrap();

    assert!(matches!(
        repo.archive_change("add-sso", date(), ArchiveOptions::default()),
        Err(SpecError::SymlinkRefused(_))
    ));
    assert_eq!(
        fs::read_to_string(outside.join("auth/spec.md")).unwrap(),
        AUTH_SPEC
    );
    assert!(root.join("openspec/changes/add-sso").exists());
    assert!(!root.join("openspec/specs/audit").exists());
    assert_eq!(
        repo.list_specs().unwrap(),
        [],
        "a symlinked spec folder is not listed"
    );
}

#[test]
fn date_prefixed_change_names_are_archived_under_their_own_name() {
    let temp = tempfile::tempdir().unwrap();
    let repo = OpenSpecRepo::init(temp.path()).unwrap();
    repo.create_change("2026-01-02-hotfix", &new_change(true))
        .unwrap();
    repo.write_change_file("2026-01-02-hotfix", ChangeFile::Tasks, "- [x] done\n")
        .unwrap();
    let receipt = repo
        .archive_change("2026-01-02-hotfix", date(), ArchiveOptions::default())
        .unwrap();
    assert_eq!(receipt.archived_as, "2026-01-02-hotfix");
}

#[test]
fn change_summary_renders_progress_operations_and_open_tasks() {
    let temp = tempfile::tempdir().unwrap();
    let repo = repo_with_sso_change(temp.path(), TASKS_OPEN);
    assert_eq!(
        repo.load_change("add-sso").unwrap().summary_markdown(),
        "# Change: add-sso\n\nWorkflow: spec-driven | Tasks: 1 of 3 done\n\n## Artifacts\n\n1. proposal (`proposal.md`): done\n2. specs (`specs/**/*.md`): done\n3. design (`design.md`): done\n4. tasks (`tasks.md`): done\n\n## Spec deltas\n\n### audit/log\n\n- ADDED: Sign-in record\n  - Scenario: Successful sign-in\n\n### auth\n\n- ADDED: Single sign-on\n  - Scenario: SSO redirect\n- MODIFIED: Session expiry\n  - Scenario: Idle session\n- REMOVED: Legacy tokens\n- RENAMED: User login -> Account sign-in\n\n## Open tasks\n\n- [ ] 1.2 Remove legacy tokens\n- [ ] 1.3 Update docs\n"
    );
}

#[test]
fn change_serialises_for_the_workbench() {
    let temp = tempfile::tempdir().unwrap();
    let repo = repo_with_sso_change(temp.path(), TASKS_OPEN);
    let json = serde_json::to_value(repo.load_change("add-sso").unwrap()).unwrap();
    assert_eq!(json["slug"], "add-sso");
    assert_eq!(json["metadata"]["created"], "2026-11-14");
    assert_eq!(json["metadata"]["skip_specs"], false);
    assert_eq!(json["artifacts"][1]["id"], "specs");
    assert_eq!(json["artifacts"][1]["state"], "done");
    let auth = &json["deltas"][1];
    assert_eq!(auth["capability"], "auth");
    assert_eq!(auth["delta"]["added"][0]["name"], "Single sign-on");
    assert_eq!(auth["delta"]["added"][0]["clauses"][0]["keyword"], "shall");
    assert_eq!(
        auth["delta"]["added"][0]["scenarios"][0]["steps"][0]["keyword"],
        "when"
    );
    assert_eq!(
        auth["delta"]["removed"][0]["reason"],
        "Replaced by single sign-on"
    );
    assert_eq!(auth["delta"]["renamed"][0]["to"], "Account sign-in");
    assert_eq!(json["tasks"]["groups"][0]["tasks"][1]["done"], false);
}
