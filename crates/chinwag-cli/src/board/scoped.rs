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

//! Subset-only open-card sync. The existing full audit is never a fallback.
use super::*;
use std::collections::BTreeSet;

const QUERY: &str = include_str!("scoped-readback.graphql");
const USAGE: &str = "usage: chinwag board push --live --scoped --tasks-dir <selected-dir> [--workspace-root <path>] [--org <org>] [--json]";

pub(super) fn requested(args: &[String]) -> Result<bool, &'static str> {
    if !args.iter().any(|a| a.starts_with("--scoped")) {
        return Ok(false);
    }
    if args.first().map(String::as_str) != Some("push") {
        return Err(USAGE);
    }
    let mut flags = BTreeSet::new();
    let mut it = args[1..].iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(a, b)| (a, Some(b)));
        if !flags.insert(flag) {
            return Err(USAGE);
        }
        match flag {
            "--live" | "--scoped" | "--json" if inline.is_none() => {}
            "--tasks-dir" | "--workspace-root" | "--org" if flag != "--org" || inline.is_none() => {
                let v = inline
                    .or_else(|| it.next().map(String::as_str))
                    .ok_or(USAGE)?;
                if v.trim().is_empty() || v.starts_with('-') {
                    return Err(USAGE);
                }
            }
            _ => return Err(USAGE),
        }
    }
    if ["--tasks-dir", "--live", "--scoped"]
        .iter()
        .all(|f| flags.contains(f))
    {
        Ok(true)
    } else {
        Err(USAGE)
    }
}

pub(super) fn check_scope(issues: &[AtomicTaskIssue]) -> Result<(), String> {
    if issues.is_empty()
        || issues.iter().any(|i| {
            i.status == BoardStatus::ShippedVerified || TicketId::parse(&i.id, "CHWG").is_none()
        })
    {
        return Err("scoped push requires a nonempty selection of unshipped CHWG tasks".into());
    }
    Ok(())
}

fn text(v: &Value) -> Result<&str, String> {
    v.as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing project value".into())
}

fn complete_nodes(v: &Value) -> Result<&[Value], String> {
    if v["pageInfo"]["hasNextPage"] != false {
        return Err("incomplete project field or assignee page".into());
    }
    v["nodes"]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| "missing connection nodes".into())
}

pub(super) struct Card {
    repo: String,
    private: bool,
    title: String,
    pub(super) fields: ProjectFields,
    issue: Option<(String, u64)>,
    item: Option<String>,
}

pub(super) type Scope = BTreeMap<String, Card>;

pub(super) fn prepare(
    cfg: &BoardConfigV1,
    issues: &[AtomicTaskIssue],
    public: &GithubRepositoryIssues,
    private: &GithubRepositoryIssues,
) -> Result<Scope, String> {
    check_scope(issues)?;
    let mut scope = Scope::new();
    for issue in issues {
        let id = &issue.id;
        let repo = cfg.target_repository(issue);
        let is_private = issue_requires_private_repo(issue);
        let inv = if is_private { private } else { public };
        let existing = inv.by_prefix.get(id);
        let expected_issue = existing.map(|e| (e.node_id.clone(), e.number));
        if existing
            .is_some_and(|e| e.node_id.trim().is_empty() || e.number == 0 || e.state != "OPEN")
            || cfg
                .synced_issue_node_ids
                .get(id)
                .is_some_and(|n| existing.is_none_or(|e| &e.node_id != n))
            || cfg
                .synced_issue_numbers
                .get(id)
                .is_some_and(|n| existing.is_none_or(|e| &e.number != n))
            || cfg
                .synced_issue_repos
                .get(id)
                .is_some_and(|r| !repo.eq_ignore_ascii_case(r))
            || cfg
                .synced_issue_urls
                .get(id)
                .is_some_and(|url| existing.is_none_or(|e| e.url != *url))
        {
            return Err("scoped target is closed or conflicts with a pinned issue mapping".into());
        }
        let title = github_issue_title(issue);
        if github_task_id_from_title(&title) != Some(id)
            || scan_entity_firewall_text(&title).is_err()
            || ![format!("[{id}]"), format!("{id}:")]
                .iter()
                .any(|p| title.strip_prefix(p).is_some_and(|s| !s.trim().is_empty()))
        {
            return Err("invalid scoped issue title".into());
        }
        let card = card_entry_from_issue(issue, Some(cfg), None, None);
        let fields = render_project_fields(cfg, issue, &card)?;
        let mut ids = BTreeSet::new();
        for (&name, v) in &fields.expected {
            if !ids.insert(text(&v["field"]["id"])?) {
                return Err("duplicate configured field ID".into());
            }
            if v.get("optionId").is_some() {
                let opt = text(&v["optionId"])?;
                let options = if name == "Status" {
                    &cfg.status_option_ids
                } else {
                    &cfg.custom_field_option_ids[name]
                };
                if options.values().filter(|id| *id == opt).count() != 1 {
                    return Err("ambiguous select option".into());
                }
            } else if v.get("text").is_some() {
                text(&v["text"])?;
            } else if v["number"]
                .as_f64()
                .is_none_or(|n| n < 0.0 || (name == "Net Hours Saved" && n != 0.0))
            {
                return Err("invalid unshipped amount".into());
            }
        }
        let card = Card {
            repo,
            private: is_private,
            title,
            fields,
            issue: expected_issue,
            item: cfg.synced_project_item_ids.get(id).cloned(),
        };
        if scope.insert(id.clone(), card).is_some() {
            return Err("duplicate scoped task".into());
        }
    }
    Ok(scope)
}

impl Card {
    fn overlaps(&self, task: &str, item: &Value) -> bool {
        let content = &item["content"];
        self.item.as_ref().is_some_and(|id| item["id"] == *id)
            || content["title"]
                .as_str()
                .and_then(github_task_id_from_title)
                == Some(task)
            || self.issue.as_ref().is_some_and(|(id, num)| {
                content["id"] == *id
                    || (content["number"] == *num
                        && content["repository"]["nameWithOwner"]
                            .as_str()
                            .is_some_and(|r| r.eq_ignore_ascii_case(&self.repo)))
            })
    }

    pub(super) fn pin(&mut self, node: &str, number: u64, item: &str) -> Result<(), String> {
        if self
            .issue
            .as_ref()
            .is_some_and(|(n, k)| n != node || *k != number)
            || self.item.as_ref().is_some_and(|i| i != item)
            || node.trim().is_empty()
            || number == 0
            || item.trim().is_empty()
        {
            return Err("conflicting scoped issue or project item identity".into());
        }
        self.issue = Some((node.to_owned(), number));
        self.item = Some(item.to_owned());
        Ok(())
    }

    fn compare(&self, task: &str, item: &Value, assignee: Option<&str>) -> Result<(), String> {
        let issue = &item["content"];
        let (node, number) = self
            .issue
            .as_ref()
            .ok_or("unexpected project task prefix")?;
        if item["isArchived"] != false
            || self.item.as_ref().is_some_and(|id| item["id"] != *id)
            || issue["__typename"] != "Issue"
            || issue["state"] != "OPEN"
            || issue["id"] != *node
            || issue["number"] != *number
            || issue["repository"]["nameWithOwner"] != self.repo
            || issue["repository"]["isPrivate"] != self.private
            || github_task_id_from_title(text(&issue["title"])?) != Some(task)
        {
            return Err("conflicting scoped membership, title, state or repository".into());
        }
        if let Some(login) = assignee {
            text(&issue["createdAt"])?;
            text(&issue["updatedAt"])?;
            if self.item.is_none()
                || issue["title"] != self.title
                || !complete_nodes(&issue["assignees"])?
                    .iter()
                    .any(|v| v["login"] == login)
            {
                return Err("scoped title or assignee mismatch".into());
            }
        }
        let mut names = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for v in complete_nodes(&item["fieldValues"])? {
            if v.as_object().is_some_and(|o| o.is_empty()) {
                continue;
            }
            let name = text(&v["field"]["name"])?;
            if !names.insert(name) || !ids.insert(text(&v["field"]["id"])?) {
                return Err("duplicate project field".into());
            }
            if name == "Status"
                && ![
                    BoardStatus::OpenBounty,
                    BoardStatus::ScopedBenchmarked,
                    BoardStatus::InFlight,
                    BoardStatus::TribunalGate,
                ]
                .iter()
                .any(|s| v["name"] == s.column_header())
            {
                return Err("refusing shipped or unknown project status".into());
            }
            if assignee.is_some()
                && let Some(want) = self.fields.expected.get(name)
            {
                let matches = if let Some(n) = want["number"].as_f64() {
                    v.as_object().is_some_and(|obj| obj.len() == 2)
                        && v["field"] == want["field"]
                        && v["number"].as_f64() == Some(n)
                } else {
                    v == want
                };
                if !matches {
                    return Err(format!("scoped field mismatch for {name}"));
                }
            }
        }
        if !names.contains("Status")
            || (assignee.is_some() && !self.fields.expected.keys().all(|name| names.contains(name)))
        {
            return Err("missing scoped project fields".into());
        }
        Ok(())
    }
}

const MISSING_MEMBER: &str = "missing scoped project member";

/// Before mutation, match visible existing items and pin any uncached membership.
/// After mutation, require an exact match for every selected issue and field.
pub(super) fn readback(
    cfg: &BoardConfigV1,
    scope: &mut Scope,
    assignee: Option<&str>,
    mut execute: impl FnMut(&str, &[(&str, &str)]) -> Result<Value, String>,
) -> Result<Value, String> {
    // A new item can lag behind the mutation response in the paged listing.
    // Re-read the complete selection once. Never repeat a write, retry an
    // identity conflict, or relax the pre-mutation membership check.
    let first = read_pages(cfg, scope, assignee, &mut execute);
    if assignee.is_some() && first.as_ref().is_err_and(|msg| msg == MISSING_MEMBER) {
        std::thread::sleep(std::time::Duration::from_secs(2));
        return read_pages(cfg, scope, assignee, &mut execute);
    }
    first
}

fn read_pages(
    cfg: &BoardConfigV1,
    scope: &mut Scope,
    assignee: Option<&str>,
    mut execute: impl FnMut(&str, &[(&str, &str)]) -> Result<Value, String>,
) -> Result<Value, String> {
    if scope.is_empty() {
        return Err("empty scope".into());
    }
    let mut matched = BTreeSet::new();
    let mut members = BTreeSet::new();
    let mut cursors = BTreeSet::new();
    let mut cursor = None::<String>;
    loop {
        let mut vars = vec![("project", cfg.project_id.as_str())];
        if let Some(c) = cursor.as_deref() {
            vars.push(("cursor", c));
        }
        let response = execute(QUERY, &vars).map_err(|_| "scoped project read failed")?;
        let node = &response["data"]["node"];
        if response
            .get("errors")
            .is_some_and(|e| e.as_array().is_none_or(|a| !a.is_empty()))
            || node["__typename"] != "ProjectV2"
            || node["id"] != cfg.project_id
        {
            return Err("invalid scoped project response".into());
        }
        let items = &node["items"];
        let nodes = items["nodes"].as_array().ok_or("missing project members")?;
        let more = items["pageInfo"]["hasNextPage"]
            .as_bool()
            .ok_or("missing project pagination")?;
        if nodes.len() > 100 || (nodes.is_empty() && (more || cursor.is_some())) {
            return Err("invalid project page size".into());
        }
        for item in nodes {
            let id = text(&item["id"])?;
            if !members.insert(id.to_owned()) {
                return Err("duplicate project member".into());
            }
            for (task, card) in scope.iter_mut().filter(|(task, c)| c.overlaps(task, item)) {
                card.compare(task, item, assignee)?;
                if !matched.insert(task.clone()) {
                    return Err("duplicate scoped match".into());
                }
                if assignee.is_none() {
                    card.item = Some(id.to_owned());
                }
            }
        }
        if !more {
            break;
        }
        let next = text(&items["pageInfo"]["endCursor"])?;
        if !cursors.insert(next.to_owned()) {
            return Err("repeated project cursor".into());
        }
        cursor = Some(next.to_owned());
    }
    if scope
        .iter()
        .any(|(task, c)| (assignee.is_some() || c.item.is_some()) && !matched.contains(task))
    {
        return Err(MISSING_MEMBER.into());
    }
    if assignee.is_none() {
        return Ok(Value::Null);
    }
    Ok(
        json!({"scope":"subset-only","scoped_readback":"matched","matched_task_ids":matched,
        "full_project_verified":false,"totals_certified":false,"shipped_settlement_certified":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_live_push_with_a_selection() {
        let args = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        assert_eq!(requested(&args("push --live")), Ok(false));
        assert_eq!(
            requested(&args("push --live --scoped --tasks-dir=selected --json")),
            Ok(true)
        );
        for bad in [
            "push --scoped --tasks-dir selected",
            "push --live --scoped",
            "push --live --scoped --tasks-dir --org acme",
            "push --live --scoped --tasks-dir selected --scoped",
            "push --live --scoped --tasks-dir selected --dry-run",
            "push --live --scoped --tasks-dir selected --private-repo other/tasks",
            "push --live --scoped=false --tasks-dir selected",
            "sync --live --scoped --tasks-dir selected",
            "sync-loop --live --scoped --tasks-dir selected",
            "init --live --scoped --tasks-dir selected",
            "verify-ledger --live --scoped --tasks-dir selected",
        ] {
            assert_eq!(
                run_board_cli(&args(bad), &mut Vec::new(), &mut Vec::new()),
                2,
                "{bad}"
            );
        }
    }

    #[test]
    fn scope_rejects_empty_invalid_or_shipped_selections() {
        assert!(check_scope(&[]).is_err());
        for task in ["CHWG-1234", "CHWG-1234.01", "CHWG-1234.01-02"] {
            let mut card = AtomicTaskIssue::new_unscoped(task, "Test", DoraTier::S);
            assert!(check_scope(std::slice::from_ref(&card)).is_ok());
            card.status = BoardStatus::ShippedVerified;
            assert!(check_scope(&[card]).is_err());
        }
        assert!(
            check_scope(&[AtomicTaskIssue::new_unscoped(
                "CHWG-1234.01-a1",
                "Test",
                DoraTier::S
            )])
            .is_err()
        );
    }
}
