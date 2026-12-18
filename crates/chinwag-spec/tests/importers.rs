// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Detection, read-only viewing, and non-destructive import of Spec Kit and Superpowers
//! repositories.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use chinwag_spec::import::{DocRole, ItemKind, Operation, StepState};
use chinwag_spec::spec::StepKeyword;
use chinwag_spec::{
    CalendarDate, ChangeFile, NewChange, OpenSpecRepo, SpecError, SpecFormat, detect_spec_formats,
    import_to_openspec, load_workspace_view,
};

const CONSTITUTION: &str = "# Acme Constitution\n\n## Core Principles\n\n### I. Test first\nEvery change starts with a failing test.\n";

const SPEC_KIT_SPEC: &str = "# Feature Specification: User Authentication\n\n**Feature Branch**: `001-user-auth`\n\n## User Scenarios & Testing\n\n### User Story 1 - Sign in (Priority: P1)\n\nA registered user signs in with email and password.\n\n**Acceptance Scenarios**:\n\n1. **Given** a registered user, **When** they submit valid credentials, **Then** a session starts\n2. **Given** a registered user, **When** the password is wrong, **Then** sign-in is refused\n\n### User Story 2 - Sign out (Priority: P2)\n\n**Acceptance Scenarios**:\n\n1. **Given** a signed-in user, **When** they sign out, **Then** the session ends\n\n### Edge Cases\n\n- What happens when the account is locked?\n\n## Requirements\n\n### Functional Requirements\n\n- **FR-001**: System MUST allow registered users to sign in with email and password\n- **FR-002**: System MUST end the session when the user signs out\n- **FR-003**: System should remember the last used email\n\n## Success Criteria\n\n- **SC-001**: 95% of sign-ins complete on the first attempt\n";

const SPEC_KIT_PLAN: &str = "# Implementation Plan: User Authentication\n\n## Summary\nSession cookies backed by the user table.\n";

const SPEC_KIT_TASKS: &str = "# Tasks: User Authentication\n\n## Phase 1: Setup\n\n- [x] T001 Create the session table\n- [ ] T002 [P] Add the sign-in endpoint\n- [ ] T003 [P] [US2] Add the sign-out endpoint\n";

const SUPERPOWERS_DESIGN: &str =
    "# Offline Sync Design\n\n## Goal\nKeep notes editable without a connection.\n";

const SUPERPOWERS_PLAN: &str = "# Offline Sync Implementation Plan\n\n### Task 1: Queue\n\n- [x] **Step 1: Write the failing test**\n- [ ] **Step 2: Implement the queue**\n\n### Task 2: Replay\n\n- [ ] **Step 1: Replay on reconnect**\n";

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

fn spec_kit_repo(root: &Path) {
    write(root, ".specify/memory/constitution.md", CONSTITUTION);
    write(root, "specs/001-user-auth/spec.md", SPEC_KIT_SPEC);
    write(root, "specs/001-user-auth/plan.md", SPEC_KIT_PLAN);
    write(root, "specs/001-user-auth/tasks.md", SPEC_KIT_TASKS);
    write(
        root,
        "specs/002-billing/spec.md",
        "# Feature Specification: Billing\n",
    );
    write(root, "specs/notes/readme.md", "not a feature folder\n");
}

fn superpowers_repo(root: &Path) {
    write(
        root,
        "docs/superpowers/specs/2026-03-01-offline-sync-design.md",
        SUPERPOWERS_DESIGN,
    );
    write(
        root,
        "docs/superpowers/plans/2026-03-02-offline-sync.md",
        SUPERPOWERS_PLAN,
    );
    write(root, "docs/superpowers/plans/notes.txt", "ignored\n");
}

fn date() -> CalendarDate {
    CalendarDate::new(2026, 11, 14).unwrap()
}

#[test]
fn formats_are_detected_from_directory_layout() {
    let temp = tempfile::tempdir().unwrap();
    assert_eq!(detect_spec_formats(temp.path()), []);

    let kit = tempfile::tempdir().unwrap();
    spec_kit_repo(kit.path());
    assert_eq!(detect_spec_formats(kit.path()), [SpecFormat::SpecKit]);

    let kit_without_dot_dir = tempfile::tempdir().unwrap();
    write(
        kit_without_dot_dir.path(),
        "specs/007-search/spec.md",
        "# Feature Specification: Search\n",
    );
    assert_eq!(
        detect_spec_formats(kit_without_dot_dir.path()),
        [SpecFormat::SpecKit]
    );

    let powers = tempfile::tempdir().unwrap();
    superpowers_repo(powers.path());
    assert_eq!(
        detect_spec_formats(powers.path()),
        [SpecFormat::Superpowers]
    );

    let lookalike = tempfile::tempdir().unwrap();
    write(
        lookalike.path(),
        "specs/overview/spec.md",
        "# Not Spec Kit\n",
    );
    write(
        lookalike.path(),
        "docs/superpowers/plans/notes.txt",
        "no markdown\n",
    );
    assert_eq!(detect_spec_formats(lookalike.path()), []);

    let all = tempfile::tempdir().unwrap();
    spec_kit_repo(all.path());
    superpowers_repo(all.path());
    OpenSpecRepo::init(all.path()).unwrap();
    assert_eq!(
        detect_spec_formats(all.path()),
        [
            SpecFormat::OpenSpec,
            SpecFormat::SpecKit,
            SpecFormat::Superpowers
        ]
    );
}

#[test]
fn spec_kit_repository_is_parsed_into_the_view() {
    let temp = tempfile::tempdir().unwrap();
    spec_kit_repo(temp.path());
    let before = snapshot(temp.path());
    let view = load_workspace_view(temp.path());
    assert_eq!(
        snapshot(temp.path()),
        before,
        "building the view must not write"
    );

    assert_eq!(view.formats, [SpecFormat::SpecKit]);
    assert_eq!(view.skipped, Vec::<String>::new());
    let principles = view.principles.as_ref().unwrap();
    assert_eq!(principles.role, DocRole::Principles);
    assert_eq!(principles.path, ".specify/memory/constitution.md");
    assert_eq!(principles.title.as_deref(), Some("Acme Constitution"));

    assert_eq!(
        view.items.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
        ["001-user-auth", "002-billing"]
    );
    let auth = &view.items[0];
    assert_eq!(auth.format, SpecFormat::SpecKit);
    assert_eq!(auth.kind, ItemKind::Feature);
    assert_eq!(auth.title, "User Authentication");
    assert!(auth.read_only);
    assert_eq!(
        auth.documents
            .iter()
            .map(|d| (d.role, d.path.as_str()))
            .collect::<Vec<_>>(),
        [
            (DocRole::Spec, "specs/001-user-auth/spec.md"),
            (DocRole::Plan, "specs/001-user-auth/plan.md"),
            (DocRole::Tasks, "specs/001-user-auth/tasks.md"),
        ]
    );
    assert!(auth.steps.iter().all(|step| step.state == StepState::Done));
    assert_eq!((auth.tasks.done, auth.tasks.total), (1, 3));

    assert_eq!(
        auth.requirements
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>(),
        [
            "User Story 1 - Sign in (Priority: P1)",
            "User Story 2 - Sign out (Priority: P2)",
            "FR-001",
            "FR-002",
            "FR-003"
        ]
    );
    let story = &auth.requirements[0];
    assert_eq!(story.scenarios.len(), 2);
    assert_eq!(
        story.scenarios[1]
            .steps
            .iter()
            .map(|s| (s.keyword, s.text.as_str()))
            .collect::<Vec<_>>(),
        [
            (StepKeyword::Given, "a registered user"),
            (StepKeyword::When, "the password is wrong"),
            (StepKeyword::Then, "sign-in is refused"),
        ]
    );
    let fr1 = &auth.requirements[2];
    assert_eq!(fr1.id.as_deref(), Some("FR-001"));
    assert_eq!(
        fr1.text,
        "System MUST allow registered users to sign in with email and password"
    );
    assert!(fr1.normative);
    assert!(!auth.requirements[4].normative, "`should` is not normative");

    let billing = &view.items[1];
    assert_eq!(billing.title, "Billing");
    assert_eq!(
        billing
            .steps
            .iter()
            .map(|s| (s.id.as_str(), s.state))
            .collect::<Vec<_>>(),
        [
            ("spec", StepState::Done),
            ("plan", StepState::Pending),
            ("tasks", StepState::Pending)
        ]
    );
}

#[test]
fn superpowers_repository_is_parsed_into_the_view() {
    let temp = tempfile::tempdir().unwrap();
    superpowers_repo(temp.path());
    let before = snapshot(temp.path());
    let view = load_workspace_view(temp.path());
    assert_eq!(snapshot(temp.path()), before);

    assert_eq!(view.formats, [SpecFormat::Superpowers]);
    assert_eq!(view.principles, None);
    assert_eq!(view.items.len(), 2);
    let design = &view.items[0];
    assert_eq!(design.kind, ItemKind::Design);
    assert_eq!(design.id, "2026-03-01-offline-sync-design");
    assert_eq!(design.title, "Offline Sync Design");
    assert_eq!(
        design.documents[0].path,
        "docs/superpowers/specs/2026-03-01-offline-sync-design.md"
    );
    assert!(design.read_only);
    let plan = &view.items[1];
    assert_eq!(plan.kind, ItemKind::Plan);
    assert_eq!(plan.title, "Offline Sync Implementation Plan");
    assert_eq!((plan.tasks.done, plan.tasks.total), (1, 3));
}

#[test]
fn one_view_unifies_openspec_spec_kit_and_superpowers() {
    let temp = tempfile::tempdir().unwrap();
    spec_kit_repo(temp.path());
    superpowers_repo(temp.path());
    let repo = OpenSpecRepo::init(temp.path()).unwrap();
    write(
        temp.path(),
        "openspec/specs/auth/spec.md",
        "# Auth Specification\n\n## Purpose\nLets people sign in.\n\n## Requirements\n\n### Requirement: User login\nThe system SHALL let a user sign in.\n\n#### Scenario: Valid\n- **WHEN** valid\n- **THEN** in\n",
    );
    let new = NewChange {
        created: date(),
        goal: Some("Add single sign-on".to_owned()),
        skip_specs: false,
    };
    repo.create_change("add-sso", &new).unwrap();
    repo.write_change_file("add-sso", ChangeFile::Proposal, "# Proposal\n")
        .unwrap();
    repo.write_change_file(
        "add-sso",
        ChangeFile::SpecDelta("auth"),
        "## ADDED Requirements\n\n### Requirement: SSO\nThe system SHALL support SSO.\n\n#### Scenario: Redirect\n- **WHEN** chosen\n- **THEN** redirected\n\n## REMOVED Requirements\n\n### Requirement: User login\n**Reason**: Replaced\n**Migration**: Use SSO\n",
    )
    .unwrap();
    fs::create_dir_all(
        temp.path()
            .join("openspec/changes/archive/2026-01-01-first"),
    )
    .unwrap();

    let view = load_workspace_view(temp.path());
    assert_eq!(
        view.formats,
        [
            SpecFormat::OpenSpec,
            SpecFormat::SpecKit,
            SpecFormat::Superpowers
        ]
    );
    assert_eq!(
        view.items
            .iter()
            .map(|i| (i.format, i.kind, i.id.as_str(), i.read_only))
            .collect::<Vec<_>>(),
        [
            (SpecFormat::OpenSpec, ItemKind::LivingSpec, "auth", false),
            (
                SpecFormat::OpenSpec,
                ItemKind::ActiveChange,
                "add-sso",
                false
            ),
            (
                SpecFormat::OpenSpec,
                ItemKind::ArchivedChange,
                "2026-01-01-first",
                true
            ),
            (
                SpecFormat::SpecKit,
                ItemKind::Feature,
                "001-user-auth",
                true
            ),
            (SpecFormat::SpecKit, ItemKind::Feature, "002-billing", true),
            (
                SpecFormat::Superpowers,
                ItemKind::Design,
                "2026-03-01-offline-sync-design",
                true
            ),
            (
                SpecFormat::Superpowers,
                ItemKind::Plan,
                "2026-03-02-offline-sync",
                true
            ),
        ]
    );
    let change = &view.items[1];
    assert_eq!(change.title, "Add single sign-on");
    assert_eq!(
        change
            .steps
            .iter()
            .map(|s| (s.id.as_str(), s.state))
            .collect::<Vec<_>>(),
        [
            ("proposal", StepState::Done),
            ("specs", StepState::Done),
            ("design", StepState::Pending),
            ("tasks", StepState::Pending),
        ]
    );
    assert_eq!(
        change
            .requirements
            .iter()
            .map(|r| (r.name.as_str(), r.operation))
            .collect::<Vec<_>>(),
        [
            ("SSO", Some(Operation::Added)),
            ("User login", Some(Operation::Removed))
        ]
    );
    assert_eq!(view.items[0].requirements[0].scenarios[0].title, "Valid");

    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["formats"][1], "spec_kit");
    assert_eq!(json["items"][3]["kind"], "feature");
    assert_eq!(json["items"][1]["requirements"][0]["operation"], "added");
    assert_eq!(json["principles"]["role"], "principles");
}

#[test]
fn spec_kit_feature_imports_into_a_new_change_without_touching_the_source() {
    let temp = tempfile::tempdir().unwrap();
    spec_kit_repo(temp.path());
    let before = snapshot(temp.path());

    let receipt =
        import_to_openspec(temp.path(), SpecFormat::SpecKit, "001-user-auth", date()).unwrap();
    assert_eq!(receipt.change, "001-user-auth");
    assert_eq!(
        receipt.written,
        [
            "openspec/changes/001-user-auth/.openspec.yaml",
            "openspec/changes/001-user-auth/proposal.md",
            "openspec/changes/001-user-auth/design.md",
            "openspec/changes/001-user-auth/tasks.md",
            "openspec/changes/001-user-auth/specs/user-auth/spec.md",
        ]
    );
    assert_eq!(
        receipt.needs_attention,
        [
            "specs/user-auth/spec.md: give each of the 3 imported requirement(s) at least one scenario"
        ]
    );

    let after = snapshot(temp.path());
    for (path, bytes) in &before {
        assert_eq!(after.get(path), Some(bytes), "{path} must be unchanged");
    }
    let read = |relative: &str| fs::read_to_string(temp.path().join(relative)).unwrap();
    assert_eq!(
        read("openspec/changes/001-user-auth/proposal.md"),
        format!(
            "<!-- Imported from `specs/001-user-auth/spec.md`. The original file is unchanged. -->\n\n{SPEC_KIT_SPEC}"
        )
    );
    assert_eq!(
        read("openspec/changes/001-user-auth/specs/user-auth/spec.md"),
        "## ADDED Requirements\n\n### Requirement: FR-001\nSystem MUST allow registered users to sign in with email and password\n\n### Requirement: FR-002\nSystem MUST end the session when the user signs out\n\n### Requirement: FR-003\nSystem should remember the last used email\n"
    );

    let repo = OpenSpecRepo::open(temp.path()).unwrap();
    let change = repo.load_change("001-user-auth").unwrap();
    assert_eq!(change.metadata.goal.as_deref(), Some("User Authentication"));
    assert_eq!(change.deltas[0].delta.added.len(), 3);
    assert_eq!(
        (change.tasks.progress().done, change.tasks.progress().total),
        (1, 3)
    );
    let codes = repo.validate_change("001-user-auth").unwrap().codes();
    assert_eq!(
        codes
            .iter()
            .filter(|c| **c == "requirement.no_scenario")
            .count(),
        3
    );

    assert!(matches!(
        import_to_openspec(temp.path(), SpecFormat::SpecKit, "001-user-auth", date()),
        Err(SpecError::ChangeExists(_))
    ));
    assert_eq!(
        snapshot(temp.path()),
        after,
        "a refused import must not write"
    );
}

#[test]
fn superpowers_documents_import_as_design_or_tasks() {
    let temp = tempfile::tempdir().unwrap();
    superpowers_repo(temp.path());
    let before = snapshot(temp.path());

    let design = import_to_openspec(
        temp.path(),
        SpecFormat::Superpowers,
        "2026-03-01-offline-sync-design",
        date(),
    )
    .unwrap();
    assert_eq!(design.change, "2026-03-01-offline-sync-design");
    assert_eq!(
        design.written,
        [
            "openspec/changes/2026-03-01-offline-sync-design/.openspec.yaml",
            "openspec/changes/2026-03-01-offline-sync-design/design.md",
        ]
    );
    assert_eq!(design.needs_attention.len(), 3);

    let plan = import_to_openspec(
        temp.path(),
        SpecFormat::Superpowers,
        "2026-03-02-offline-sync",
        date(),
    )
    .unwrap();
    assert_eq!(
        plan.written,
        [
            "openspec/changes/2026-03-02-offline-sync/.openspec.yaml",
            "openspec/changes/2026-03-02-offline-sync/tasks.md",
        ]
    );
    let repo = OpenSpecRepo::open(temp.path()).unwrap();
    let progress = repo
        .load_change("2026-03-02-offline-sync")
        .unwrap()
        .tasks
        .progress();
    assert_eq!((progress.done, progress.total), (1, 3));

    let after = snapshot(temp.path());
    for (path, bytes) in &before {
        assert_eq!(after.get(path), Some(bytes), "{path} must be unchanged");
    }
}

#[test]
fn import_refuses_unknown_and_native_items() {
    let temp = tempfile::tempdir().unwrap();
    spec_kit_repo(temp.path());
    let before = snapshot(temp.path());
    for (format, id) in [
        (SpecFormat::SpecKit, "999-missing"),
        (SpecFormat::SpecKit, "../001-user-auth"),
        (SpecFormat::Superpowers, "001-user-auth"),
        (SpecFormat::OpenSpec, "001-user-auth"),
    ] {
        assert!(
            matches!(
                import_to_openspec(temp.path(), format, id, date()),
                Err(SpecError::ImportSourceNotFound(_))
            ),
            "{format:?} {id}"
        );
    }
    assert_eq!(snapshot(temp.path()), before);
}

#[cfg(unix)]
#[test]
fn symlinked_spec_files_are_skipped_not_followed() {
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    let secret = temp.path().join("secret.md");
    fs::write(
        &secret,
        "# Top Secret Title\n\n- **FR-001**: System MUST leak\n",
    )
    .unwrap();
    write(
        &root,
        "specs/001-real/spec.md",
        "# Feature Specification: Real\n",
    );
    fs::create_dir_all(root.join("specs/002-linked")).unwrap();
    symlink(&secret, root.join("specs/002-linked/spec.md")).unwrap();
    fs::create_dir_all(root.join("docs/superpowers")).unwrap();
    symlink(temp.path(), root.join("docs/superpowers/specs")).unwrap();

    let view = load_workspace_view(&root);
    assert_eq!(
        view.items.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
        ["001-real"]
    );
    assert_eq!(
        view.skipped,
        ["specs/002-linked/spec.md: symbolic links are not followed"]
    );
    assert!(!serde_json::to_string(&view).unwrap().contains("Top Secret"));
}
