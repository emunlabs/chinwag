// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Line-level Markdown facts shared by the spec, delta, and importer parsers: input
//! normalisation, fenced-code masking, and the heading shapes OpenSpec assigns meaning to.

/// Strips a byte-order mark and converts CRLF and lone CR line endings to LF.
pub(crate) fn normalize(input: &str) -> String {
    input
        .strip_prefix('\u{feff}')
        .unwrap_or(input)
        .replace("\r\n", "\n")
        .replace('\r', "\n")
}

/// `true` for every line inside a fenced code block, fence lines included. Headings on masked
/// lines carry no structure. An unclosed fence runs to the end of the input.
pub(crate) fn fence_mask(lines: &[&str]) -> Vec<bool> {
    let mut mask = Vec::with_capacity(lines.len());
    let mut open: Option<(char, usize)> = None;
    for line in lines {
        let trimmed = line.trim_start();
        let marker = trimmed.chars().next().filter(|c| matches!(c, '`' | '~'));
        let run = marker.map_or(0, |m| trimmed.chars().take_while(|c| *c == m).count());
        match (open, marker) {
            (Some((fence, length)), Some(m)) if m == fence && run >= length => {
                mask.push(true);
                if trimmed[run..].trim().is_empty() {
                    open = None;
                }
            }
            (Some(_), _) => mask.push(true),
            (None, Some(m)) if run >= 3 && !(m == '`' && trimmed[run..].contains('`')) => {
                open = Some((m, run));
                mask.push(true);
            }
            (None, _) => mask.push(false),
        }
    }
    mask
}

/// Splits an ATX heading at column zero into its level and title, without the closing `#` run.
pub(crate) fn heading(line: &str) -> Option<(usize, &str)> {
    let level = line.bytes().take_while(|b| *b == b'#').count();
    if !(1..=6).contains(&level) {
        return None;
    }
    let rest = &line[level..];
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let title = strip_closing(rest);
    (!title.is_empty()).then_some((level, title))
}

/// Removes a trailing ` ###` closing sequence and surrounding whitespace.
pub(crate) fn strip_closing(title: &str) -> &str {
    let trimmed = title.trim();
    let without = trimmed.trim_end_matches('#');
    if without.len() < trimmed.len() && without.ends_with([' ', '\t']) {
        without.trim_end()
    } else {
        trimmed
    }
}

/// Name from a `### Requirement: <name>` line. The keyword is case-insensitive and the space
/// after `###` is optional.
pub(crate) fn requirement_header(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("###")?;
    if rest.starts_with('#') {
        return None;
    }
    let name = strip_prefix_ignore_case(rest.trim_start(), "requirement:")?;
    let name = strip_closing(name);
    (!name.is_empty()).then_some(name)
}

/// `(title, labelled)` from any level-four heading. `labelled` is true for `#### Scenario: …`.
pub(crate) fn scenario_header(line: &str) -> Option<(&str, bool)> {
    let (level, title) = heading(line)?;
    if level != 4 {
        return None;
    }
    Some(match strip_prefix_ignore_case(title, "scenario:") {
        Some(name) => (name.trim(), true),
        None => (title, false),
    })
}

/// Title of a level-two heading.
pub(crate) fn section_header(line: &str) -> Option<&str> {
    heading(line).and_then(|(level, title)| (level == 2).then_some(title))
}

pub(crate) fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// Case- and whitespace-insensitive form of a requirement name, used only to detect near
/// misses such as a re-added requirement that differs by capitalisation.
pub(crate) fn fold_name(name: &str) -> String {
    name.split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whole-word, case-sensitive search for an ASCII keyword.
pub(crate) fn contains_word(text: &str, word: &str) -> bool {
    let bytes = text.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    text.match_indices(word).any(|(start, _)| {
        let end = start + word.len();
        (start == 0 || !is_word(bytes[start - 1])) && (end == bytes.len() || !is_word(bytes[end]))
    })
}

/// Collapses runs of blank lines outside fences to one, trims the end, and terminates the
/// text with exactly one newline.
pub(crate) fn tidy(text: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let mask = fence_mask(&lines);
    let mut out: Vec<&str> = Vec::with_capacity(lines.len());
    for (line, fenced) in lines.iter().zip(mask) {
        let blank_run = !fenced && line.is_empty() && out.last().is_some_and(|l| l.is_empty());
        if !blank_run {
            out.push(line);
        }
    }
    let mut joined = out.join("\n").trim_end().to_owned();
    joined.push('\n');
    joined
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fences_mask_their_contents_and_respect_marker_length() {
        let text = "a\n```md\n## inside\n```\nb\n~~~~\n```\n~~~\n~~~~\nc\n``` x`y\nd";
        let lines: Vec<&str> = text.split('\n').collect();
        assert_eq!(
            fence_mask(&lines),
            [
                false, true, true, true, false, true, true, true, true, false, false, false
            ]
        );
    }

    #[test]
    fn unclosed_fence_masks_to_end_of_input() {
        let lines = ["```", "## heading", "text"];
        assert_eq!(fence_mask(&lines), [true, true, true]);
    }

    #[test]
    fn requirement_and_scenario_headers_are_recognised() {
        assert_eq!(
            requirement_header("### Requirement: User login"),
            Some("User login")
        );
        assert_eq!(
            requirement_header("###requirement:  Spaced  ###"),
            Some("Spaced")
        );
        assert_eq!(requirement_header("#### Requirement: too deep"), None);
        assert_eq!(requirement_header("### Requirement:"), None);
        assert_eq!(requirement_header("### Other: thing"), None);
        assert_eq!(
            scenario_header("#### Scenario: Works"),
            Some(("Works", true))
        );
        assert_eq!(
            scenario_header("#### Edge case ##"),
            Some(("Edge case", false))
        );
        assert_eq!(scenario_header("### Scenario: wrong level"), None);
        assert_eq!(
            section_header("## ADDED Requirements ##"),
            Some("ADDED Requirements")
        );
        assert_eq!(section_header("##NoSpace"), None);
    }

    #[test]
    fn whole_word_keyword_search() {
        assert!(contains_word("The system SHALL respond", "SHALL"));
        assert!(contains_word("MUST.", "MUST"));
        assert!(!contains_word("MUSTARD", "MUST"));
        assert!(!contains_word("the system shall respond", "SHALL"));
    }

    #[test]
    fn tidy_collapses_blank_runs_outside_fences_only() {
        assert_eq!(
            tidy("a\n\n\n\nb\n```\nx\n\n\ny\n```\n\n\n"),
            "a\n\nb\n```\nx\n\n\ny\n```\n"
        );
    }

    #[test]
    fn normalize_handles_bom_and_line_endings() {
        assert_eq!(normalize("\u{feff}a\r\nb\rc\n"), "a\nb\nc\n");
    }
}
