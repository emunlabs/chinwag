// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Project configuration (`openspec/config.yaml`), per-change metadata (`.openspec.yaml`),
//! and the calendar date used in both and in archive directory names.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use thiserror::Error;

use crate::schema::DEFAULT_SCHEMA;
use crate::yaml::{self, Yaml, YamlError};

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum MetadataError {
    #[error(transparent)]
    Yaml(#[from] YamlError),
    #[error("the file must be a mapping of keys to values")]
    NotAMapping,
    #[error("`{field}` {problem}")]
    Field {
        field: &'static str,
        problem: &'static str,
    },
}

fn invalid(field: &'static str, problem: &'static str) -> MetadataError {
    MetadataError::Field { field, problem }
}

/// A proleptic Gregorian calendar date. The archive date is passed in by the caller so that
/// archiving is a pure function of its inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(into = "String")]
pub struct CalendarDate {
    year: u16,
    month: u8,
    day: u8,
}

fn days_in_month(year: u16, month: u8) -> u8 {
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    }
}

impl CalendarDate {
    pub fn new(year: u16, month: u8, day: u8) -> Option<Self> {
        ((1..=9999).contains(&year) && day >= 1 && day <= days_in_month(year, month))
            .then_some(Self { year, month, day })
    }

    /// Parses exactly `YYYY-MM-DD`.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let shape_ok = bytes.len() == 10
            && bytes[4] == b'-'
            && bytes[7] == b'-'
            && bytes
                .iter()
                .enumerate()
                .all(|(i, b)| matches!(i, 4 | 7) || b.is_ascii_digit());
        if !shape_ok {
            return None;
        }
        Self::new(
            text[0..4].parse().ok()?,
            text[5..7].parse().ok()?,
            text[8..10].parse().ok()?,
        )
    }

    /// The UTC date at `seconds` after the Unix epoch.
    pub fn from_unix_seconds(seconds: u64) -> Option<Self> {
        // Civil-from-days, shifting the epoch to 0000-03-01 so leap days fall at year end.
        let days = i64::try_from(seconds / 86_400).ok()? + 719_468;
        let era = days.div_euclid(146_097);
        let day_of_era = days.rem_euclid(146_097);
        let year_of_era =
            (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let shifted_month = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
        let month = if shifted_month < 10 {
            shifted_month + 3
        } else {
            shifted_month - 9
        };
        let year = year_of_era + era * 400 + i64::from(month <= 2);
        Self::new(
            u16::try_from(year).ok()?,
            u8::try_from(month).ok()?,
            u8::try_from(day).ok()?,
        )
    }

    /// Today's date in UTC. Callers that want the user's local date should build it themselves.
    pub fn today_utc() -> Option<Self> {
        let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        Self::from_unix_seconds(elapsed.as_secs())
    }
}

impl fmt::Display for CalendarDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl From<CalendarDate> for String {
    fn from(date: CalendarDate) -> Self {
        date.to_string()
    }
}

fn root_map(doc: &Yaml) -> Result<&[(String, Yaml)], MetadataError> {
    match doc {
        Yaml::Null => Ok(&[]),
        other => other.as_map().ok_or(MetadataError::NotAMapping),
    }
}

fn text_field(doc: &Yaml, field: &'static str) -> Result<Option<String>, MetadataError> {
    match doc.get(field) {
        None | Some(Yaml::Null) => Ok(None),
        Some(value) => match value.as_str() {
            Some(text) if !text.trim().is_empty() => Ok(Some(text.to_owned())),
            _ => Err(invalid(field, "must be non-empty text")),
        },
    }
}

fn flag(doc: &Yaml, field: &'static str) -> Result<bool, MetadataError> {
    match doc.get(field) {
        None | Some(Yaml::Null) => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or(invalid(field, "must be true or false")),
    }
}

fn text_list(value: &Yaml, field: &'static str) -> Result<Vec<String>, MetadataError> {
    value
        .as_seq()
        .and_then(|items| {
            items
                .iter()
                .map(|item| {
                    item.as_str()
                        .filter(|s| !s.trim().is_empty())
                        .map(str::to_owned)
                })
                .collect::<Option<Vec<_>>>()
        })
        .ok_or(invalid(field, "must be a list of non-empty text"))
}

/// `openspec/config.yaml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProjectConfig {
    /// Workflow schema used by changes that do not name their own.
    pub schema: String,
    /// Free-form project background shown to whoever drafts an artifact.
    pub context: Option<String>,
    /// Extra drafting rules per artifact id.
    pub rules: BTreeMap<String, Vec<String>>,
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            schema: DEFAULT_SCHEMA.to_owned(),
            context: None,
            rules: BTreeMap::new(),
        }
    }
}

impl ProjectConfig {
    pub fn parse(text: &str) -> Result<Self, MetadataError> {
        let doc = Yaml::parse(text)?;
        root_map(&doc)?;
        let mut rules = BTreeMap::new();
        match doc.get("rules") {
            None | Some(Yaml::Null) => {}
            Some(node) => {
                let entries = node
                    .as_map()
                    .ok_or(invalid("rules", "must map artifact ids to lists"))?;
                for (artifact, list) in entries {
                    rules.insert(artifact.clone(), text_list(list, "rules")?);
                }
            }
        }
        Ok(Self {
            schema: text_field(&doc, "schema")?.unwrap_or_else(|| DEFAULT_SCHEMA.to_owned()),
            context: text_field(&doc, "context")?,
            rules,
        })
    }

    pub fn render(&self) -> String {
        let mut out = format!("schema: {}\n", yaml::quote(&self.schema));
        if let Some(context) = &self.context {
            out.push_str(&format!("context: {}\n", yaml::quote(context)));
        }
        if !self.rules.is_empty() {
            out.push_str("rules:\n");
            for (artifact, rules) in &self.rules {
                out.push_str(&format!("  {}:\n", yaml::quote(artifact)));
                for rule in rules {
                    out.push_str(&format!("    - {}\n", yaml::quote(rule)));
                }
            }
        }
        out
    }
}

/// `openspec/changes/<slug>/.openspec.yaml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChangeMetadata {
    pub schema: String,
    pub created: Option<CalendarDate>,
    pub goal: Option<String>,
    pub affected_areas: Vec<String>,
    /// The change alters no spec-level behaviour and carries no deltas.
    pub skip_specs: bool,
    pub retire_capabilities: bool,
    /// Keys this engine does not know. `x-` extension keys are not listed.
    pub unknown_keys: Vec<String>,
}

const KNOWN_KEYS: [&str; 7] = [
    "schema",
    "created",
    "goal",
    "affected_areas",
    "initiative",
    "skip_specs",
    "retire_capabilities",
];

impl ChangeMetadata {
    pub fn new(schema: &str) -> Self {
        Self {
            schema: schema.to_owned(),
            created: None,
            goal: None,
            affected_areas: Vec::new(),
            skip_specs: false,
            retire_capabilities: false,
            unknown_keys: Vec::new(),
        }
    }

    pub fn parse(text: &str) -> Result<Self, MetadataError> {
        let doc = Yaml::parse(text)?;
        let entries = root_map(&doc)?;
        let created = match doc.get("created") {
            None | Some(Yaml::Null) => None,
            Some(value) => Some(
                value
                    .as_str()
                    .and_then(CalendarDate::parse)
                    .ok_or(invalid("created", "must be a date written as YYYY-MM-DD"))?,
            ),
        };
        let affected_areas = match doc.get("affected_areas") {
            None | Some(Yaml::Null) => Vec::new(),
            Some(value) => text_list(value, "affected_areas")?,
        };
        Ok(Self {
            schema: text_field(&doc, "schema")?.ok_or(invalid("schema", "is required"))?,
            created,
            goal: text_field(&doc, "goal")?,
            affected_areas,
            skip_specs: flag(&doc, "skip_specs")?,
            retire_capabilities: flag(&doc, "retire_capabilities")?,
            unknown_keys: entries
                .iter()
                .map(|(key, _)| key.as_str())
                .filter(|key| !KNOWN_KEYS.contains(key) && !key.starts_with("x-"))
                .map(str::to_owned)
                .collect(),
        })
    }

    pub fn render(&self) -> String {
        let mut out = format!("schema: {}\n", yaml::quote(&self.schema));
        if let Some(created) = self.created {
            out.push_str(&format!("created: {created}\n"));
        }
        if let Some(goal) = &self.goal {
            out.push_str(&format!("goal: {}\n", yaml::quote(goal)));
        }
        if !self.affected_areas.is_empty() {
            out.push_str("affected_areas:\n");
            for area in &self.affected_areas {
                out.push_str(&format!("  - {}\n", yaml::quote(area)));
            }
        }
        if self.skip_specs {
            out.push_str("skip_specs: true\n");
        }
        if self.retire_capabilities {
            out.push_str("retire_capabilities: true\n");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar_date_parses_and_validates() {
        assert_eq!(
            CalendarDate::parse("2026-11-14").unwrap().to_string(),
            "2026-11-14"
        );
        assert_eq!(
            CalendarDate::parse("2024-02-29").unwrap().to_string(),
            "2024-02-29"
        );
        for bad in [
            "2026-02-29",
            "2100-02-29",
            "2026-13-01",
            "2026-00-10",
            "2026-04-31",
            "2026-1-1",
            "26-11-14",
            "2026/11/14",
            "2026-11-14T00",
            "0000-01-01",
            "",
            "２０２６-11-14",
        ] {
            assert_eq!(CalendarDate::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn calendar_date_from_unix_seconds_matches_known_dates() {
        let date = |seconds| {
            CalendarDate::from_unix_seconds(seconds)
                .unwrap()
                .to_string()
        };
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(86_399), "1970-01-01");
        assert_eq!(date(86_400), "1970-01-02");
        assert_eq!(date(951_782_400), "2000-02-29");
        assert_eq!(date(951_868_800), "2000-03-01");
        assert_eq!(date(1_709_164_800), "2024-02-29");
        assert_eq!(date(1_794_614_400), "2026-11-14");
        assert_eq!(date(4_102_444_800), "2100-01-01");
        assert!(CalendarDate::today_utc().is_some());
    }

    #[test]
    fn project_config_parses_defaults_and_rules() {
        assert_eq!(ProjectConfig::parse("").unwrap(), ProjectConfig::default());
        let config = ProjectConfig::parse(
            "schema: spec-driven\n\ncontext: |\n  Rust workspace.\n\nrules:\n  specs:\n    - Include failure scenarios\n  tasks:\n    - Each task names its check\n",
        )
        .unwrap();
        assert_eq!(config.schema, "spec-driven");
        assert_eq!(config.context.as_deref(), Some("Rust workspace.\n"));
        assert_eq!(config.rules["specs"], ["Include failure scenarios"]);
        assert_eq!(ProjectConfig::parse(&config.render()).unwrap(), config);
    }

    #[test]
    fn project_config_refuses_wrong_shapes() {
        assert_eq!(
            ProjectConfig::parse("- a\n- b\n"),
            Err(MetadataError::NotAMapping)
        );
        assert!(matches!(
            ProjectConfig::parse("rules: nope\n"),
            Err(MetadataError::Field { field: "rules", .. })
        ));
        assert!(matches!(
            ProjectConfig::parse("schema: [a]\n"),
            Err(MetadataError::Field {
                field: "schema",
                ..
            })
        ));
        assert!(matches!(
            ProjectConfig::parse("a: &x 1\n"),
            Err(MetadataError::Yaml(_))
        ));
    }

    #[test]
    fn change_metadata_reads_skip_specs() {
        let metadata =
            ChangeMetadata::parse("schema: spec-driven\ncreated: 2026-02-21\nskip_specs: true\n")
                .unwrap();
        assert!(metadata.skip_specs);
        assert_eq!(metadata.created, CalendarDate::new(2026, 2, 21));
        assert!(metadata.unknown_keys.is_empty());

        let plain = ChangeMetadata::parse("schema: spec-driven\n").unwrap();
        assert!(!plain.skip_specs);
        assert_eq!(plain, ChangeMetadata::new("spec-driven"));
    }

    #[test]
    fn change_metadata_round_trips() {
        let metadata = ChangeMetadata {
            schema: "spec-driven".to_owned(),
            created: CalendarDate::new(2026, 11, 14),
            goal: Some("Tidy: the \"build\" scripts".to_owned()),
            affected_areas: vec!["ci".to_owned(), "docs".to_owned()],
            skip_specs: true,
            retire_capabilities: false,
            unknown_keys: Vec::new(),
        };
        assert_eq!(ChangeMetadata::parse(&metadata.render()).unwrap(), metadata);
    }

    #[test]
    fn change_metadata_is_strict_about_types() {
        let field_of = |text: &str| match ChangeMetadata::parse(text) {
            Err(MetadataError::Field { field, .. }) => field,
            other => panic!("expected a field error, got {other:?}"),
        };
        assert_eq!(field_of("created: 2026-02-21\n"), "schema");
        assert_eq!(field_of("schema: s\nskip_specs: \"true\"\n"), "skip_specs");
        assert_eq!(field_of("schema: s\nskip_specs: yes\n"), "skip_specs");
        assert_eq!(field_of("schema: s\ncreated: yesterday\n"), "created");
        assert_eq!(
            field_of("schema: s\naffected_areas: one\n"),
            "affected_areas"
        );
        assert_eq!(field_of("schema: s\ngoal: []\n"), "goal");
    }

    #[test]
    fn unknown_keys_are_reported_and_extension_keys_are_exempt() {
        let metadata = ChangeMetadata::parse(
            "schema: s\nskip_spec: true\nx-team: platform\ninitiative:\n  store: main\n  id: q4\n",
        )
        .unwrap();
        assert_eq!(metadata.unknown_keys, ["skip_spec"]);
        assert!(!metadata.skip_specs);
    }
}
