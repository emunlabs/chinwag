// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Strict YAML subset reader for OpenSpec metadata files.
//!
//! OpenSpec's `config.yaml`, `schema.yaml` and `.openspec.yaml` use block mappings, block
//! sequences, single-line flow sequences of scalars, quoted and plain scalars, and `|` / `>`
//! block scalars. This reader accepts exactly that and refuses everything else with a line
//! number, so a repository under inspection cannot reach anchors, aliases, tags, merge keys,
//! or unbounded nesting. Input is capped at [`MAX_YAML_BYTES`] and [`MAX_DEPTH`] levels.

use thiserror::Error;

pub const MAX_YAML_BYTES: usize = 1_048_576;
pub const MAX_DEPTH: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Yaml {
    Null,
    Scalar { text: String, quoted: bool },
    Seq(Vec<Yaml>),
    Map(Vec<(String, Yaml)>),
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("line {line}: {kind}")]
pub struct YamlError {
    pub line: usize,
    pub kind: YamlErrorKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum YamlErrorKind {
    #[error("document is larger than the supported size")]
    TooLarge,
    #[error("nesting is deeper than the supported depth")]
    TooDeep,
    #[error("tab character used for indentation")]
    TabIndent,
    #[error("unsupported YAML feature: {0}")]
    Unsupported(&'static str),
    #[error("duplicate mapping key `{0}`")]
    DuplicateKey(String),
    #[error("unexpected indentation")]
    BadIndent,
    #[error("expected `key: value`")]
    ExpectedKey,
    #[error("unterminated quoted scalar")]
    UnterminatedQuote,
    #[error("invalid escape sequence")]
    BadEscape,
    #[error("unexpected content after value")]
    TrailingContent,
    #[error("malformed flow sequence")]
    BadFlowSequence,
}

impl Yaml {
    pub fn parse(input: &str) -> Result<Self, YamlError> {
        if input.len() > MAX_YAML_BYTES {
            return Err(YamlError {
                line: 1,
                kind: YamlErrorKind::TooLarge,
            });
        }
        Parser::new(input).document()
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Scalar { text, .. } => Some(text),
            _ => None,
        }
    }

    /// Core-schema booleans only. A quoted `"true"` is a string.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Scalar {
                text,
                quoted: false,
            } => match text.as_str() {
                "true" | "True" | "TRUE" => Some(true),
                "false" | "False" | "FALSE" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        match self {
            Self::Scalar {
                text,
                quoted: false,
            } if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => text.parse().ok(),
            _ => None,
        }
    }

    pub fn as_seq(&self) -> Option<&[Yaml]> {
        match self {
            Self::Seq(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(String, Yaml)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Yaml> {
        self.as_map()?
            .iter()
            .find_map(|(k, v)| (k == key).then_some(v))
    }
}

/// Renders `value` as a double-quoted YAML scalar that this reader and any YAML 1.2 parser
/// decode back to the same string.
pub fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Clone, Copy)]
struct Line<'a> {
    number: usize,
    indent: usize,
    text: &'a str,
    raw: &'a str,
    tab_indent: bool,
}

struct Parser<'a> {
    lines: Vec<Line<'a>>,
    pos: usize,
}

fn err<T>(line: usize, kind: YamlErrorKind) -> Result<T, YamlError> {
    Err(YamlError { line, kind })
}

fn is_seq_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn is_comment_or_blank(text: &str) -> bool {
    text.is_empty() || text.starts_with('#')
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        let lines = input
            .split('\n')
            .enumerate()
            .map(|(index, raw)| {
                let raw = raw.strip_suffix('\r').unwrap_or(raw);
                let indent = raw.len() - raw.trim_start_matches(' ').len();
                let rest = &raw[indent..];
                Line {
                    number: index + 1,
                    indent,
                    text: rest.trim_end(),
                    raw,
                    tab_indent: rest.starts_with('\t') && !rest.trim().is_empty(),
                }
            })
            .collect();
        Self { lines, pos: 0 }
    }

    /// Advances past blank and comment lines and returns the next structural line.
    fn peek(&mut self) -> Result<Option<Line<'a>>, YamlError> {
        while let Some(line) = self.lines.get(self.pos).copied() {
            if line.tab_indent {
                return err(line.number, YamlErrorKind::TabIndent);
            }
            if is_comment_or_blank(line.text) {
                self.pos += 1;
            } else {
                return Ok(Some(line));
            }
        }
        Ok(None)
    }

    fn document(mut self) -> Result<Yaml, YamlError> {
        if let Some(line) = self.peek()?
            && line.indent == 0
            && line.text == "---"
        {
            self.pos += 1;
        }
        let Some(first) = self.peek()? else {
            return Ok(Yaml::Null);
        };
        let value = self.block(first.indent, 0)?;
        match self.peek()? {
            None => Ok(value),
            Some(line) if line.text == "---" || line.text == "..." => err(
                line.number,
                YamlErrorKind::Unsupported("multiple documents"),
            ),
            Some(line) => err(line.number, YamlErrorKind::BadIndent),
        }
    }

    fn block(&mut self, indent: usize, depth: usize) -> Result<Yaml, YamlError> {
        let Some(line) = self.peek()? else {
            return Ok(Yaml::Null);
        };
        if depth > MAX_DEPTH {
            return err(line.number, YamlErrorKind::TooDeep);
        }
        if is_seq_item(line.text) {
            self.sequence(indent, depth)
        } else {
            self.mapping(indent, depth)
        }
    }

    fn sequence(&mut self, indent: usize, depth: usize) -> Result<Yaml, YamlError> {
        let mut items = Vec::new();
        while let Some(line) = self.peek()? {
            if line.indent < indent || !is_seq_item(line.text) {
                break;
            }
            if line.indent > indent {
                return err(line.number, YamlErrorKind::BadIndent);
            }
            let rest = line.text[1..].trim_start();
            let offset = line.text.len() - rest.len();
            if is_comment_or_blank(rest) {
                self.pos += 1;
                items.push(self.nested_or_null(indent, depth)?);
            } else if is_seq_item(rest) || split_key(rest, line.number)?.is_some() {
                // `- key: value` opens a block whose indentation is the column of `key`.
                let slot = &mut self.lines[self.pos];
                slot.indent = indent + offset;
                slot.text = rest;
                items.push(self.block(indent + offset, depth + 1)?);
            } else {
                items.push(self.inline_value(rest, indent, line.number)?);
            }
        }
        Ok(Yaml::Seq(items))
    }

    fn nested_or_null(&mut self, indent: usize, depth: usize) -> Result<Yaml, YamlError> {
        match self.peek()? {
            Some(next) if next.indent > indent => self.block(next.indent, depth + 1),
            _ => Ok(Yaml::Null),
        }
    }

    fn mapping(&mut self, indent: usize, depth: usize) -> Result<Yaml, YamlError> {
        let mut entries: Vec<(String, Yaml)> = Vec::new();
        while let Some(line) = self.peek()? {
            let document_marker = line.indent == 0 && matches!(line.text, "---" | "...");
            if line.indent < indent || document_marker {
                break;
            }
            if line.indent > indent {
                return err(line.number, YamlErrorKind::BadIndent);
            }
            let Some((key, rest)) = split_key(line.text, line.number)? else {
                return err(line.number, YamlErrorKind::ExpectedKey);
            };
            if entries.iter().any(|(existing, _)| *existing == key) {
                return err(line.number, YamlErrorKind::DuplicateKey(key));
            }
            let rest = rest.trim_start();
            let value = if is_comment_or_blank(rest) {
                self.pos += 1;
                match self.peek()? {
                    Some(next) if next.indent > indent => self.block(next.indent, depth + 1)?,
                    // A sequence may sit at the same column as the key that owns it.
                    Some(next) if next.indent == indent && is_seq_item(next.text) => {
                        if depth + 1 > MAX_DEPTH {
                            return err(next.number, YamlErrorKind::TooDeep);
                        }
                        self.sequence(indent, depth + 1)?
                    }
                    _ => Yaml::Null,
                }
            } else {
                self.inline_value(rest, indent, line.number)?
            };
            entries.push((key, value));
        }
        Ok(Yaml::Map(entries))
    }

    /// Parses a value that starts on the current line. `parent_indent` bounds block scalars.
    fn inline_value(
        &mut self,
        rest: &'a str,
        parent_indent: usize,
        number: usize,
    ) -> Result<Yaml, YamlError> {
        self.pos += 1;
        let unsupported = |what| err(number, YamlErrorKind::Unsupported(what));
        match rest.as_bytes()[0] {
            b'|' | b'>' => self.block_scalar(rest, parent_indent, number),
            b'[' => flow_sequence(rest, number),
            b'{' => {
                if strip_comment(rest).trim_end() == "{}" {
                    Ok(Yaml::Map(Vec::new()))
                } else {
                    unsupported("flow mappings")
                }
            }
            b'&' => unsupported("anchors"),
            b'*' => unsupported("aliases"),
            b'!' => unsupported("tags"),
            b'@' | b'`' | b'%' => unsupported("reserved indicator at start of scalar"),
            b'"' | b'\'' => {
                let (text, after) = quoted(rest, number)?;
                if !is_comment_or_blank(after.trim_start())
                    || (!after.is_empty() && !after.starts_with([' ', '\t']))
                {
                    return err(number, YamlErrorKind::TrailingContent);
                }
                Ok(Yaml::Scalar { text, quoted: true })
            }
            _ => plain(strip_comment(rest).trim_end(), number),
        }
    }

    fn block_scalar(
        &mut self,
        header: &str,
        parent_indent: usize,
        number: usize,
    ) -> Result<Yaml, YamlError> {
        let folded = header.starts_with('>');
        let indicators = strip_comment(&header[1..]).trim_end();
        let chomp = match indicators {
            "" => Chomp::Clip,
            "-" => Chomp::Strip,
            "+" => Chomp::Keep,
            _ => {
                return err(
                    number,
                    YamlErrorKind::Unsupported("block scalar indentation indicator"),
                );
            }
        };
        let mut content_indent: Option<usize> = None;
        let mut body: Vec<&str> = Vec::new();
        while let Some(line) = self.lines.get(self.pos) {
            if line.raw.trim().is_empty() {
                body.push("");
                self.pos += 1;
                continue;
            }
            let column = match content_indent {
                Some(column) => column,
                None if line.indent > parent_indent => *content_indent.insert(line.indent),
                None => break,
            };
            if line.indent < column {
                break;
            }
            body.push(&line.raw[column..]);
            self.pos += 1;
        }
        let trailing_blank = body.iter().rev().take_while(|line| line.is_empty()).count();
        let content = &body[..body.len() - trailing_blank];
        let mut text = if folded {
            fold(content, number)?
        } else {
            content.join("\n")
        };
        match chomp {
            Chomp::Strip => {}
            Chomp::Clip if content.is_empty() => {}
            Chomp::Clip => text.push('\n'),
            Chomp::Keep => {
                if !content.is_empty() {
                    text.push('\n');
                }
                text.push_str(&"\n".repeat(trailing_blank));
            }
        }
        Ok(Yaml::Scalar { text, quoted: true })
    }
}

#[derive(Clone, Copy)]
enum Chomp {
    Clip,
    Strip,
    Keep,
}

fn fold(lines: &[&str], number: usize) -> Result<String, YamlError> {
    let mut out = String::new();
    let mut previous_was_text = false;
    for line in lines {
        if line.is_empty() {
            out.push('\n');
            previous_was_text = false;
        } else if line.starts_with([' ', '\t']) {
            return err(
                number,
                YamlErrorKind::Unsupported("more-indented lines inside a folded scalar"),
            );
        } else {
            if previous_was_text {
                out.push(' ');
            }
            out.push_str(line);
            previous_was_text = true;
        }
    }
    Ok(out)
}

/// Removes a trailing ` # comment` from an unquoted value.
fn strip_comment(text: &str) -> &str {
    if text.starts_with('#') {
        return "";
    }
    let bytes = text.as_bytes();
    (1..bytes.len())
        .find(|&i| bytes[i] == b'#' && matches!(bytes[i - 1], b' ' | b'\t'))
        .map_or(text, |i| &text[..i])
}

fn plain(text: &str, number: usize) -> Result<Yaml, YamlError> {
    if text.contains(": ") || text.ends_with(':') {
        return err(
            number,
            YamlErrorKind::Unsupported("`: ` inside an unquoted value (quote the value)"),
        );
    }
    Ok(match text {
        "" | "~" | "null" | "Null" | "NULL" => Yaml::Null,
        _ => Yaml::Scalar {
            text: text.to_owned(),
            quoted: false,
        },
    })
}

/// Splits `key: rest`. Returns `None` when the line is not a mapping entry.
fn split_key(text: &str, number: usize) -> Result<Option<(String, &str)>, YamlError> {
    if text.starts_with(['"', '\'']) {
        let (key, after) = quoted(text, number)?;
        return Ok(match after.strip_prefix(':') {
            Some(rest) if rest.is_empty() || rest.starts_with([' ', '\t']) => Some((key, rest)),
            _ => None,
        });
    }
    let bytes = text.as_bytes();
    let Some(colon) = (0..bytes.len())
        .find(|&i| bytes[i] == b':' && matches!(bytes.get(i + 1), None | Some(b' ' | b'\t')))
    else {
        return Ok(None);
    };
    let key = text[..colon].trim_end();
    if key == "<<" {
        return err(number, YamlErrorKind::Unsupported("merge keys"));
    }
    if key == "?" || key.starts_with("? ") {
        return err(number, YamlErrorKind::Unsupported("complex mapping keys"));
    }
    if key.is_empty()
        || key.starts_with(['&', '*', '!', '|', '>', '%', '@', '`', '{', '[', '#', ','])
        || key.contains(" #")
    {
        return err(number, YamlErrorKind::ExpectedKey);
    }
    Ok(Some((key.to_owned(), &text[colon + 1..])))
}

/// Decodes a quoted scalar at the start of `text` and returns it with the remaining text.
fn quoted(text: &str, number: usize) -> Result<(String, &str), YamlError> {
    let mut chars = text.char_indices();
    let Some((_, quote)) = chars.next() else {
        return err(number, YamlErrorKind::UnterminatedQuote);
    };
    let mut out = String::new();
    while let Some((index, ch)) = chars.next() {
        if quote == '\'' {
            if ch != '\'' {
                out.push(ch);
            } else if text[index + 1..].starts_with('\'') {
                out.push('\'');
                chars.next();
            } else {
                return Ok((out, &text[index + 1..]));
            }
            continue;
        }
        match ch {
            '"' => return Ok((out, &text[index + 1..])),
            '\\' => {
                let Some((_, escape)) = chars.next() else {
                    return err(number, YamlErrorKind::UnterminatedQuote);
                };
                let digits = match escape {
                    '\\' | '"' | '/' => {
                        out.push(escape);
                        continue;
                    }
                    'n' => {
                        out.push('\n');
                        continue;
                    }
                    't' => {
                        out.push('\t');
                        continue;
                    }
                    'r' => {
                        out.push('\r');
                        continue;
                    }
                    '0' => {
                        out.push('\0');
                        continue;
                    }
                    'x' => 2,
                    'u' => 4,
                    _ => return err(number, YamlErrorKind::BadEscape),
                };
                let mut code = 0u32;
                for _ in 0..digits {
                    let digit = chars.next().and_then(|(_, c)| c.to_digit(16));
                    let Some(digit) = digit else {
                        return err(number, YamlErrorKind::BadEscape);
                    };
                    code = code * 16 + digit;
                }
                let Some(decoded) = char::from_u32(code) else {
                    return err(number, YamlErrorKind::BadEscape);
                };
                out.push(decoded);
            }
            other => out.push(other),
        }
    }
    err(number, YamlErrorKind::UnterminatedQuote)
}

fn flow_sequence(text: &str, number: usize) -> Result<Yaml, YamlError> {
    let bad = || err(number, YamlErrorKind::BadFlowSequence);
    let mut rest = text[1..].trim_start();
    let mut items = Vec::new();
    loop {
        if let Some(after) = rest.strip_prefix(']') {
            if !is_comment_or_blank(after.trim_start())
                || (!after.is_empty() && !after.starts_with([' ', '\t']))
            {
                return err(number, YamlErrorKind::TrailingContent);
            }
            return Ok(Yaml::Seq(items));
        }
        if rest.is_empty() {
            return bad();
        }
        let after_item = if rest.starts_with(['"', '\'']) {
            let (text, after) = quoted(rest, number)?;
            items.push(Yaml::Scalar { text, quoted: true });
            after.trim_start()
        } else {
            if rest.starts_with(['[', '{']) {
                return err(
                    number,
                    YamlErrorKind::Unsupported("nested flow collections"),
                );
            }
            if rest.starts_with(['&', '*', '!']) {
                return err(
                    number,
                    YamlErrorKind::Unsupported("anchors, aliases, or tags"),
                );
            }
            let end = rest.find([',', ']']).ok_or(YamlError {
                line: number,
                kind: YamlErrorKind::BadFlowSequence,
            })?;
            let item = rest[..end].trim();
            if item.is_empty() || item.contains(['{', '[', '#']) {
                return bad();
            }
            items.push(plain(item, number)?);
            &rest[end..]
        };
        rest = match after_item.strip_prefix(',') {
            Some(next) => next.trim_start(),
            None if after_item.starts_with(']') => after_item,
            None => return bad(),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar(text: &str) -> Yaml {
        Yaml::Scalar {
            text: text.to_owned(),
            quoted: false,
        }
    }

    fn kind(input: &str) -> YamlErrorKind {
        Yaml::parse(input).expect_err("input must be refused").kind
    }

    #[test]
    fn parses_project_config_shape() {
        let doc = Yaml::parse(
            "schema: spec-driven\n\ncontext: |\n  Tech stack: Rust\n\n  Keep it small.\n\nrules:\n  specs:\n    - Include failure scenarios\n    - \"Quote: this\"\n  tasks: []\n",
        )
        .unwrap();
        assert_eq!(doc.get("schema"), Some(&scalar("spec-driven")));
        assert_eq!(
            doc.get("context").and_then(Yaml::as_str),
            Some("Tech stack: Rust\n\nKeep it small.\n")
        );
        let specs = doc.get("rules").and_then(|r| r.get("specs")).unwrap();
        assert_eq!(
            specs.as_seq().unwrap()[0].as_str(),
            Some("Include failure scenarios")
        );
        assert_eq!(specs.as_seq().unwrap()[1].as_str(), Some("Quote: this"));
        assert_eq!(
            doc.get("rules").and_then(|r| r.get("tasks")),
            Some(&Yaml::Seq(Vec::new()))
        );
    }

    #[test]
    fn parses_sequence_of_mappings_with_flow_requires() {
        let doc = Yaml::parse(
            "artifacts:\n  - id: proposal\n    generates: proposal.md\n    requires: []\n  - id: specs\n    generates: \"specs/**/*.md\"\n    requires:\n      - proposal\n  - id: tasks\n    requires: [specs, 'design']  # both\napply:\n  requires: [tasks]\n",
        )
        .unwrap();
        let artifacts = doc.get("artifacts").and_then(Yaml::as_seq).unwrap();
        assert_eq!(artifacts.len(), 3);
        assert_eq!(
            artifacts[1].get("generates").unwrap().as_str(),
            Some("specs/**/*.md")
        );
        assert_eq!(
            artifacts[1].get("requires").unwrap().as_seq().unwrap()[0].as_str(),
            Some("proposal")
        );
        let tasks_requires = artifacts[2].get("requires").unwrap().as_seq().unwrap();
        assert_eq!(
            tasks_requires
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect::<Vec<_>>(),
            ["specs", "design"]
        );
    }

    #[test]
    fn sequence_at_key_column_belongs_to_the_key() {
        let doc = Yaml::parse("rules:\n- one\n- two\nschema: x\n").unwrap();
        assert_eq!(doc.get("rules").unwrap().as_seq().unwrap().len(), 2);
        assert_eq!(doc.get("schema").unwrap().as_str(), Some("x"));
    }

    #[test]
    fn typed_scalars_follow_the_core_schema() {
        let doc =
            Yaml::parse("a: true\nb: \"true\"\nc: 7\nd: ~\ne: 2026-11-14\nf: 'it''s'\n").unwrap();
        assert_eq!(doc.get("a").unwrap().as_bool(), Some(true));
        assert_eq!(doc.get("b").unwrap().as_bool(), None);
        assert_eq!(doc.get("c").unwrap().as_u32(), Some(7));
        assert!(doc.get("d").unwrap().is_null());
        assert_eq!(doc.get("e").unwrap().as_str(), Some("2026-11-14"));
        assert_eq!(doc.get("f").unwrap().as_str(), Some("it's"));
    }

    #[test]
    fn block_scalar_chomping_and_folding() {
        let doc = Yaml::parse(
            "a: |-\n  one\n  two\n\nb: >\n  folded\n  line\n\n  next\nc: |+\n  keep\n\nd: x\n",
        )
        .unwrap();
        assert_eq!(doc.get("a").unwrap().as_str(), Some("one\ntwo"));
        assert_eq!(doc.get("b").unwrap().as_str(), Some("folded line\nnext\n"));
        assert_eq!(doc.get("c").unwrap().as_str(), Some("keep\n\n"));
        assert_eq!(doc.get("d").unwrap().as_str(), Some("x"));
    }

    #[test]
    fn block_scalar_keeps_hash_and_colon_content() {
        let doc = Yaml::parse("instruction: |\n  # Heading\n  key: value\n    indented\nnext: 1\n")
            .unwrap();
        assert_eq!(
            doc.get("instruction").unwrap().as_str(),
            Some("# Heading\nkey: value\n  indented\n")
        );
    }

    #[test]
    fn double_quoted_escapes_decode() {
        let doc = Yaml::parse("a: \"tab\\there \\\"q\\\" \\u00e9 \\x41\"\n").unwrap();
        assert_eq!(doc.get("a").unwrap().as_str(), Some("tab\there \"q\" é A"));
    }

    #[test]
    fn quote_round_trips_through_the_reader() {
        for value in [
            "plain",
            "with: colon",
            "quote \" and \\ slash",
            "line\nbreak\ttab",
            " # not a comment",
            "",
        ] {
            let doc = Yaml::parse(&format!("k: {}\n", quote(value))).unwrap();
            assert_eq!(doc.get("k").unwrap().as_str(), Some(value), "{value:?}");
        }
    }

    #[test]
    fn leading_document_marker_and_comments_are_skipped() {
        let doc = Yaml::parse("# header\n---\nschema: spec-driven # trailing\n").unwrap();
        assert_eq!(doc.get("schema").unwrap().as_str(), Some("spec-driven"));
        assert_eq!(Yaml::parse("# only a comment\n").unwrap(), Yaml::Null);
    }

    #[test]
    fn refuses_anchors_aliases_tags_and_merge_keys() {
        assert_eq!(kind("a: &x 1\n"), YamlErrorKind::Unsupported("anchors"));
        assert_eq!(kind("a: *x\n"), YamlErrorKind::Unsupported("aliases"));
        assert_eq!(
            kind("a: !!binary AAAA\n"),
            YamlErrorKind::Unsupported("tags")
        );
        assert_eq!(kind("<<: 1\n"), YamlErrorKind::Unsupported("merge keys"));
        assert_eq!(
            kind("a: {b: 1}\n"),
            YamlErrorKind::Unsupported("flow mappings")
        );
        assert_eq!(
            kind("a: [[1]]\n"),
            YamlErrorKind::Unsupported("nested flow collections")
        );
        assert_eq!(
            kind("a: 1\n---\nb: 2\n"),
            YamlErrorKind::Unsupported("multiple documents")
        );
    }

    #[test]
    fn refuses_structural_errors_with_line_numbers() {
        assert_eq!(
            Yaml::parse("a: 1\na: 2\n").unwrap_err(),
            YamlError {
                line: 2,
                kind: YamlErrorKind::DuplicateKey("a".to_owned())
            }
        );
        assert_eq!(kind("a: 1\n\tb: 2\n"), YamlErrorKind::TabIndent);
        assert_eq!(kind("a: 1\n  b: 2\n"), YamlErrorKind::BadIndent);
        assert_eq!(kind("a:\n  just text\n"), YamlErrorKind::ExpectedKey);
        assert_eq!(kind("a: \"open\n"), YamlErrorKind::UnterminatedQuote);
        assert_eq!(kind("a: \"bad \\q\"\n"), YamlErrorKind::BadEscape);
        assert_eq!(kind("a: \"x\" y\n"), YamlErrorKind::TrailingContent);
        assert_eq!(kind("a: [x, y\n"), YamlErrorKind::BadFlowSequence);
        assert_eq!(kind("a: [x,, y]\n"), YamlErrorKind::BadFlowSequence);
        assert!(matches!(kind("a: b: c\n"), YamlErrorKind::Unsupported(_)));
    }

    #[test]
    fn refuses_oversized_and_overdeep_documents() {
        let big = format!("a: \"{}\"\n", "x".repeat(MAX_YAML_BYTES));
        assert_eq!(kind(&big), YamlErrorKind::TooLarge);

        let mut deep = String::new();
        for level in 0..=MAX_DEPTH + 1 {
            deep.push_str(&" ".repeat(level));
            deep.push_str("k:\n");
        }
        assert_eq!(kind(&deep), YamlErrorKind::TooDeep);

        let nested_seq = format!("{}x\n", "- ".repeat(MAX_DEPTH + 2));
        assert_eq!(kind(&nested_seq), YamlErrorKind::TooDeep);
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let alphabet = [
            "a", ":", " ", "-", "\n", "\"", "'", "[", "]", "{", "}", "|", ">", "#", "\t", "\\",
            ",", "&", "*", "é", "\r",
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..4000 {
            let mut input = String::new();
            for _ in 0..24 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                input.push_str(alphabet[(state % alphabet.len() as u64) as usize]);
            }
            let _ = Yaml::parse(&input);
        }
    }
}
