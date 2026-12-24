// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

#![cfg(target_os = "macos")]
#![forbid(unsafe_code)]

use chinwag_cli::board::{
    AtomicTaskIssue, BoardConfigV1, BoardPolicyTomlV1, BoardStatus, DoraTier,
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    process::{Command, Output},
};

const TASK: &str = "CHWG-1234.01-02";

fn issue() -> AtomicTaskIssue {
    let mut issue = AtomicTaskIssue::new_unscoped(TASK, "Synthetic", DoraTier::S);
    issue.primary_function = Some("Engineering".into());
    issue.assigned_seats = vec!["DEV".into(), "QA".into()];
    issue
}

fn fixture() -> (Value, Value) {
    let mut schema = vec![];
    let mut values = vec![json!({})];
    for (i, (name, value)) in [
        (
            "Status",
            json!(BoardStatus::ScopedBenchmarked.column_header()),
        ),
        ("Function / Team", json!("Engineering")),
        ("DORA Baseline", json!(DoraTier::S.canonical_option_label())),
        ("Δ Speedup vs. DORA", json!("📐 Baseline Locked — Queued")),
        ("Execution Mode", json!("Pair · 100 Cr")),
        ("Baseline Hours", json!(8.5)),
        ("Net Hours Saved", json!(0)),
        ("Credits Used", json!(0)),
        ("Chinwag Cycle Time", json!("Queued · Ready")),
        ("Verification Receipt", json!("Scoped · Baseline locked")),
        (
            "Cryptographic Receipt",
            json!("Pending · no signature verified"),
        ),
        ("Active Seats", json!("■ DEV · ■ QA")),
    ]
    .into_iter()
    .enumerate()
    {
        let field = json!({"id":format!("field{i}"),"name":name});
        let mut definition = field.clone();
        values.push(match i {
            0..=4 => {
                let option = format!("option{i}");
                definition["options"] = json!([{"id":option,"name":value}]);
                json!({"field":field,"name":value,"optionId":option})
            }
            5..=7 => json!({"field":field,"number":value}),
            _ => json!({"field":field,"text":value}),
        });
        schema.push(definition);
    }
    let project = json!({"node":{"id":"project","public":false,"fields":{"nodes":schema,"pageInfo":{"hasNextPage":false}}}});
    let item = json!({"id":"item","isArchived":false,"content":{
        "__typename":"Issue","id":"issue","number":7,"state":"OPEN","title":format!("[{TASK}] Synthetic"),
        "repository":{"nameWithOwner":"acme-co/tasks","isPrivate":true},
        "createdAt":"2026-01-01","updatedAt":"2026-01-02",
        "assignees":{"nodes":[{"login":"owner"}],"pageInfo":{"hasNextPage":false}}},
        "fieldValues":{"nodes":values,"pageInfo":{"hasNextPage":false}}});
    (project, item)
}

fn page(nodes: &[Value], more: bool) -> Value {
    json!({"node":{"__typename":"ProjectV2","id":"project","items":{"nodes":nodes,
        "pageInfo":{"hasNextPage":more,"endCursor":"next"}}}})
}

/// Child PATH contains only this finite, synthetic response script. Any
/// unexpected command fails, including schema, view, status or settlement writes.
fn push(issue: AtomicTaskIssue, before: Value, after: Value) -> (Output, usize) {
    push_with_retry(issue, before, after, Value::Null)
}

fn push_with_retry(
    issue: AtomicTaskIssue,
    before: Value,
    after: Value,
    retry: Value,
) -> (Output, usize) {
    let root = tempfile::tempdir().unwrap();
    let tasks = root.path().join(".chinwag/tasks");
    fs::create_dir_all(tasks.join("issues")).unwrap();
    let policy = BoardPolicyTomlV1::starter(
        "acme-co",
        7,
        Some("project"),
        "acme-co/product",
        Some("acme-co/tasks"),
        "CHWG",
    );
    fs::write(
        root.path().join(".chinwag/board.toml"),
        policy.to_toml_string(),
    )
    .unwrap();
    fs::write(tasks.join("issues/selected.md"), issue.to_markdown()).unwrap();
    BoardConfigV1 {
        org: "acme-co".into(),
        project_id: "project".into(),
        project_number: 7,
        public_repo: Some("acme-co/product".into()),
        private_repo: Some("acme-co/tasks".into()),
        assignee_login: Some("owner".into()),
        ..Default::default()
    }
    .save(&tasks)
    .unwrap();
    for path in ["board-live-verification.json", "board-cards.json"] {
        fs::write(tasks.join(path), "sentinel").unwrap();
    }
    let (schema, _) = fixture();
    let unrelated = (0..100)
        .map(|i| json!({"id":format!("other{i}"),"content":null}))
        .collect::<Vec<_>>();
    let issue_record = json!({"id":"issue","title":format!("[{TASK}] Old"),"number":7,"url":"https://example.test/7","state":"OPEN"});
    let inventory = |private: bool| {
        json!({"repository":{"id":"repo",
        "nameWithOwner":if private{"acme-co/tasks"}else{"acme-co/product"},
        "isPrivate":private,"issues":{"nodes":if private{vec![issue_record.clone()]}else{vec![]},"pageInfo":{"hasNextPage":false}}}})
    };
    let mut script = String::from(
        "#!/bin/sh\nn=0\nif [ -f count ]; then read -r n < count; fi\nn=$((n+1))\necho \"$n\" > count\ncase \"$n:$*\" in\n",
    );
    for (i, (check, response)) in [
        ("repository(owner:*name=product", inventory(false)),
        ("repository(owner:*name=tasks", inventory(true)),
        ("fields(first: 100)", schema),
        ("query ScopedProjectReadback", page(&unrelated, true)),
        (
            "query ScopedProjectReadback*cursor=next",
            page(&[before], false),
        ),
        ("user(login:", json!({"user":{"id":"user"}})),
        (
            "updateIssue(input:*issueId=issue",
            json!({"updateIssue":{"issue":issue_record}}),
        ),
        (
            "addProjectV2ItemById(input:*contentId=issue",
            json!({"addProjectV2ItemById":{"item":{"id":"item"}}}),
        ),
        ("updateProjectV2ItemFieldValue*field11", json!({})),
        ("query ScopedProjectReadback", page(&unrelated, true)),
        ("query ScopedProjectReadback*cursor=next", after),
        ("query ScopedProjectReadback", page(&unrelated, true)),
        ("query ScopedProjectReadback*cursor=next", retry),
    ]
    .into_iter()
    .enumerate()
    {
        let pattern = check
            .split('*')
            .map(|s| format!("'{s}'"))
            .collect::<Vec<_>>()
            .join("*");
        script.push_str(&format!(
            "{}:*{pattern}*) printf '%s\\n' '{}' ;;\n",
            i + 1,
            json!({"data":response})
        ));
    }
    script.push_str("*) echo 'unexpected mock call' >&2; exit 42 ;;\nesac\n");
    let gh = root.path().join("gh");
    fs::write(&gh, script).unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o700)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_chinwag"))
        .current_dir(root.path())
        .env("PATH", root.path())
        .args(["board", "push", "--scoped", "--live", "--tasks-dir"])
        .arg(&tasks)
        .output()
        .unwrap();
    for path in ["board-live-verification.json", "board-cards.json"] {
        assert_eq!(fs::read_to_string(tasks.join(path)).unwrap(), "sentinel");
    }
    let count = fs::read_to_string(root.path().join("count"))
        .ok()
        .map_or(0, |n| n.trim().parse().unwrap());
    (out, count)
}

#[test]
fn scoped_push_uses_governed_identity_and_no_global_writes() {
    let (_, item) = fixture();
    let (out, count) = push(issue(), item.clone(), page(&[item], false));
    assert!(out.status.success(), "calls={count}, {out:?}");
    assert_eq!(count, 11);
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        json!({
        "scope":"subset-only","scoped_readback":"matched","matched_task_ids":[TASK],
        "full_project_verified":false,"totals_certified":false,"shipped_settlement_certified":false})
    );
}

#[test]
fn refuses_shipped_scope_and_remote_shipped_status_before_writes() {
    let (_, mut item) = fixture();
    let mut invalid = issue();
    invalid.status = BoardStatus::ShippedVerified;
    let (out, count) = push(invalid, item.clone(), Value::Null);
    assert!(!out.status.success());
    assert_eq!(count, 0);
    item["fieldValues"]["nodes"][1]["name"] = json!(BoardStatus::ShippedVerified.column_header());
    let (out, count) = push(issue(), item, Value::Null);
    assert!(!out.status.success());
    assert_eq!(count, 5, "{out:?}");
}

#[test]
fn late_page_tampering_fails_without_a_global_fallback() {
    for (path, replacement) in [
        ("/id", json!("changed")),
        ("/isArchived", json!(true)),
        ("/content/id", json!("wrong")),
        ("/content/number", json!(100)),
        ("/content/title", json!("unrelated")),
        ("/content/repository/nameWithOwner", json!("other/repo")),
        ("/content/repository/isPrivate", json!(false)),
        ("/fieldValues/nodes/1/optionId", json!("wrong")),
        ("/fieldValues/nodes/3/field/id", json!("wrong")),
        ("/fieldValues/nodes/7/number", json!("0")),
        ("/fieldValues/nodes/10/text", json!("changed")),
        ("/fieldValues/pageInfo/hasNextPage", json!(true)),
    ] {
        let (_, item) = fixture();
        let mut changed = item.clone();
        *changed.pointer_mut(path).unwrap() = replacement;
        let (out, count) = push(issue(), item, page(&[changed], false));
        assert_eq!(count, 11, "{out:?}");
        assert!(
            !out.status.success() && out.stdout.is_empty(),
            "{path}: {out:?}"
        );
    }
}

#[test]
fn missing_after_write_rechecks_pages_once_without_repeating_mutations() {
    let (_, item) = fixture();
    let absent = page(&[json!({"id":"other100","content":null})], false);
    let (out, count) = push_with_retry(
        issue(),
        item.clone(),
        absent.clone(),
        page(std::slice::from_ref(&item), false),
    );
    assert_eq!(count, 13, "{out:?}");
    assert!(out.status.success(), "{out:?}");
    let (out, count) = push_with_retry(issue(), item, absent.clone(), absent);
    assert_eq!(count, 13, "{out:?}");
    assert!(!out.status.success() && out.stdout.is_empty(), "{out:?}");
}
