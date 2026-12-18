// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Task checklists (`tasks.md`): `- [ ]` / `- [x]` items grouped under `##` headings.

use serde::Serialize;

use crate::markdown::{normalize, section_header};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Task {
    pub text: String,
    pub done: bool,
    /// One-based line number in the source file.
    pub line: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TaskGroup {
    /// `None` for tasks listed before the first `##` heading.
    pub title: Option<String>,
    pub tasks: Vec<Task>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TaskProgress {
    pub total: usize,
    pub done: usize,
}

impl TaskProgress {
    pub fn remaining(self) -> usize {
        self.total - self.done
    }

    pub fn is_complete(self) -> bool {
        self.done == self.total
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TaskList {
    pub groups: Vec<TaskGroup>,
}

impl TaskList {
    pub fn parse(markdown: &str) -> Self {
        let normalized = normalize(markdown);
        let mut groups: Vec<TaskGroup> = Vec::new();
        for (index, line) in normalized.split('\n').enumerate() {
            if let Some(title) = section_header(line) {
                groups.push(TaskGroup {
                    title: Some(title.to_owned()),
                    tasks: Vec::new(),
                });
            } else if let Some((done, text)) = checkbox(line) {
                if groups.is_empty() {
                    groups.push(TaskGroup {
                        title: None,
                        tasks: Vec::new(),
                    });
                }
                if let Some(group) = groups.last_mut() {
                    group.tasks.push(Task {
                        text: text.to_owned(),
                        done,
                        line: index + 1,
                    });
                }
            }
        }
        groups.retain(|group| !group.tasks.is_empty());
        Self { groups }
    }

    pub fn progress(&self) -> TaskProgress {
        let tasks = self.groups.iter().flat_map(|group| &group.tasks);
        TaskProgress {
            total: tasks.clone().count(),
            done: tasks.filter(|task| task.done).count(),
        }
    }
}

/// Reads a list item that starts with a checkbox. Only a box holding a lone `x` or `X` is
/// done; `[~]`, `[-]`, and `[]` are tracked as open. A box that is the text of a Markdown
/// link (`- [x](url)`) is not a checkbox.
fn checkbox(line: &str) -> Option<(bool, &str)> {
    let item = line.trim_start();
    let after_bullet = match item.strip_prefix(['-', '*', '+']) {
        Some(rest) => rest,
        None => {
            let digits = item.bytes().take_while(u8::is_ascii_digit).count();
            if !(1..=9).contains(&digits) {
                return None;
            }
            item[digits..].strip_prefix(['.', ')'])?
        }
    };
    let inner_and_rest = after_bullet.trim_start().strip_prefix('[')?;
    let (inner, rest) = inner_and_rest.split_once(']')?;
    let marker = inner.trim();
    if marker.chars().count() > 1 {
        return None;
    }
    let blank_box = marker.is_empty() && !inner.is_empty();
    if !blank_box && rest.starts_with(['(', '[']) {
        return None;
    }
    Some((matches!(marker, "x" | "X"), rest.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_tasks_under_headings_and_counts_progress() {
        let list = TaskList::parse(
            "# Tasks\n\n- [x] 0.1 Before any group\n\n## 1. Setup\n\n- [ ] 1.1 Create module\n- [x] 1.2 Add dependency\n\n## 2. Build\n\n1. [X] Numbered done\n2) [ ] Numbered open\n\n## Workflow follow-up\n\n- Archive the change after review.\n",
        );
        assert_eq!(
            list.groups
                .iter()
                .map(|g| g.title.as_deref())
                .collect::<Vec<_>>(),
            [None, Some("1. Setup"), Some("2. Build")]
        );
        assert_eq!(
            list.groups[1].tasks,
            [
                Task {
                    text: "1.1 Create module".to_owned(),
                    done: false,
                    line: 7
                },
                Task {
                    text: "1.2 Add dependency".to_owned(),
                    done: true,
                    line: 8
                },
            ]
        );
        assert_eq!(list.progress(), TaskProgress { total: 5, done: 3 });
        assert_eq!(list.progress().remaining(), 2);
        assert!(!list.progress().is_complete());
    }

    #[test]
    fn only_a_lone_x_marks_a_task_done() {
        let cases = [
            ("- [x] a", Some(true)),
            ("- [X] a", Some(true)),
            ("- [ x] a", Some(true)),
            ("- [ x ] a", Some(true)),
            ("- [ ] a", Some(false)),
            ("- [] a", Some(false)),
            ("- [~] a", Some(false)),
            ("- [-] a", Some(false)),
            ("* [ ] a", Some(false)),
            ("+ [x] a", Some(true)),
            ("  - [x] nested", Some(true)),
            ("12. [x] a", Some(true)),
            ("-[x] tight", Some(true)),
            ("- [xx] a", None),
            ("- [x](https://example.invalid) link", None),
            ("- [x][ref] link", None),
            ("- [ ](odd) still a box", Some(false)),
            ("- plain bullet", None),
            ("[x] no bullet", None),
            ("1234567890. [x] too many digits", None),
            ("- [x", None),
            ("text - [x] mid-line", None),
        ];
        for (line, expected) in cases {
            assert_eq!(checkbox(line).map(|(done, _)| done), expected, "{line:?}");
        }
    }

    #[test]
    fn empty_input_has_no_tasks_and_is_complete() {
        let list = TaskList::parse("# Tasks\n\nNothing tracked.\n");
        assert!(list.groups.is_empty());
        assert_eq!(list.progress(), TaskProgress::default());
        assert!(list.progress().is_complete());
    }
}
