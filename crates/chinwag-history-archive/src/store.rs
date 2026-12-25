// Copyright (c) 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
use crate::{Event, Manifest, digest, duckdb_ffi::DuckDb, model::MAX_INPUT};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    path::Path,
};
fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}
pub(crate) fn literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}
pub fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let mut file = crate::namespace::open_checked(path, false)?;
    let m = file.metadata().map_err(error)?;
    if !m.is_file() || m.nlink() != 1 || m.len() > MAX_INPUT {
        return Err("input is not a bounded regular nonlinked file".into());
    }
    let mut out = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_INPUT + 1)
        .read_to_end(&mut out)
        .map_err(error)?;
    if out.len() as u64 > MAX_INPUT {
        return Err("input grew past bound".into());
    }
    Ok(out)
}
pub(crate) fn private_dir(path: &Path) -> Result<(), String> {
    let directory = crate::namespace::open_checked(path, true)?;
    let m = directory.metadata().map_err(error)?;
    if !m.is_dir() || m.file_type().is_symlink() || m.mode() & 0o777 != 0o700 {
        return Err("dataset directory must be a physical mode0700 directory".into());
    }
    Ok(())
}
fn immutable(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = crate::namespace::create_file(path)?;
    f.write_all(bytes).map_err(error)?;
    f.sync_all().map_err(error)
}
pub fn events(path: &Path) -> Result<Vec<Event>, String> {
    events_bytes(&read_bounded(path)?)
}
pub(crate) fn events_bytes(data: &[u8]) -> Result<Vec<Event>, String> {
    if data.len() as u64 > MAX_INPUT {
        return Err("input outside byte bound".into());
    }
    let text = std::str::from_utf8(data).map_err(error)?;
    let mut ids = BTreeSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let e: Event = serde_json::from_str(line).map_err(error)?;
        e.validate()?;
        if !ids.insert(e.id.clone()) {
            return Err("duplicate event id".into());
        }
        out.push(e);
    }
    if out.is_empty() || out.len() > 10000 {
        return Err("event count outside archive bound".into());
    }
    Ok(out)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dataset {
    manifest: Manifest,
    jsonl_sha256: String,
    parquet_sha256: String,
}
pub(crate) fn connect(path: &Path) -> Result<DuckDb, String> {
    let db = DuckDb::open(path)?;
    db.execute("SET autoinstall_known_extensions=false; SET autoload_known_extensions=false; SET memory_limit='128MB'; SET threads=1;")?;
    Ok(db)
}
pub fn ingest(
    policy: &crate::ArchiveTargetPolicyV1,
    manifest: &Manifest,
    input: &Path,
    root: &Path,
) -> Result<serde_json::Value, String> {
    manifest.validate(policy)?;
    let source = events(input)?;
    let mut canonical = String::new();
    for event in &source {
        canonical.push_str(&manifest.approve(event)?);
        canonical.push('\n');
    }
    if canonical.len() as u64 > MAX_INPUT {
        return Err("canonical batch exceeds limit".into());
    }
    private_dir(root)?;
    if fs::read_dir(root).map_err(error)?.next().is_some() {
        return Err("dataset root must be empty; archives are immutable".into());
    }
    // A missing library must fail before any directory or object is created, or the
    // empty root becomes a partial archive and the next ingest is refused forever.
    crate::duckdb_ffi::ensure_loaded()?;
    crate::namespace::mkdir_private(&root.join("objects"))?;
    crate::namespace::mkdir_private(&root.join("cache"))?;
    let jsonl_sha256 = digest(canonical.as_bytes());
    immutable(
        &root.join("objects").join(format!("{jsonl_sha256}.jsonl")),
        canonical.as_bytes(),
    )?;
    let parquet = root.join("objects").join(format!("{jsonl_sha256}.parquet"));
    let db = connect(&root.join("cache/catalog.duckdb"))?;
    db.execute(
        "CREATE TABLE events(id VARCHAR PRIMARY KEY,ts VARCHAR,body VARCHAR,event_json VARCHAR);",
    )?;
    for event in &source {
        db.execute(&format!(
            "INSERT INTO events VALUES ({},{},{},{});",
            literal(&event.id),
            literal(&event.timestamp_utc),
            literal(&event.text),
            literal(&event.canonical()?)
        ))?;
    }
    db.execute(&format!("SET allowed_paths=[{}]; SET enable_external_access=false; COPY events TO {} (FORMAT PARQUET);",literal(parquet.to_str().ok_or("nonUTF8 path")?),literal(parquet.to_str().ok_or("nonUTF8 path")?)))?;
    let parquet_sha256 = digest(&read_bounded(&parquet)?);
    let dataset = Dataset {
        manifest: manifest.clone(),
        jsonl_sha256: jsonl_sha256.clone(),
        parquet_sha256: parquet_sha256.clone(),
    };
    immutable(
        &root.join("dataset.json"),
        &serde_json::to_vec(&dataset).map_err(error)?,
    )?;
    Ok(
        serde_json::json!({"ok":true,"classification":"derived_context","events":source.len(),"jsonl_sha256":jsonl_sha256,"parquet_sha256":parquet_sha256,"cloud_upload":"not_performed"}),
    )
}
pub struct Archive {
    db: DuckDb,
    manifest: Manifest,
}
impl Archive {
    pub fn open(policy: &crate::ArchiveTargetPolicyV1, root: &Path) -> Result<Self, String> {
        private_dir(root)?;
        private_dir(&root.join("objects"))?;
        private_dir(&root.join("cache"))?;
        let ds: Dataset =
            serde_json::from_slice(&read_bounded(&root.join("dataset.json"))?).map_err(error)?;
        ds.manifest.validate(policy)?;
        for h in [&ds.jsonl_sha256, &ds.parquet_sha256] {
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("invalid object digest".into());
            }
        }
        let jsonl = root
            .join("objects")
            .join(format!("{}.jsonl", ds.jsonl_sha256));
        let parquet = root
            .join("objects")
            .join(format!("{}.parquet", ds.jsonl_sha256));
        if digest(&read_bounded(&jsonl)?) != ds.jsonl_sha256
            || digest(&read_bounded(&parquet)?) != ds.parquet_sha256
        {
            return Err("immutable object digest mismatch".into());
        }
        for e in events(&jsonl)? {
            ds.manifest.approve(&e)?;
        }
        let db = connect(Path::new(":memory:"))?;
        db.execute(&format!("SET allowed_paths=[{}]; SET enable_external_access=false; CREATE TABLE events AS SELECT * FROM read_parquet({});",literal(parquet.to_str().ok_or("nonUTF8 path")?),literal(parquet.to_str().ok_or("nonUTF8 path")?)))?;
        Ok(Self {
            db,
            manifest: ds.manifest,
        })
    }
    pub fn search(&self, query: &str, limit: usize) -> Result<serde_json::Value, String> {
        if query.is_empty() || query.len() > 256 || !(1..=20).contains(&limit) {
            return Err("search requires1..256bytes and limit1..20".into());
        }
        let rows=self.db.query_rows_varchar(&format!("SELECT event_json FROM events WHERE contains(lower(body),lower({})) ORDER BY ts,id LIMIT {limit}",literal(query)))?;
        let mut out = Vec::new();
        for row in rows {
            let event: Event = serde_json::from_str(&row[0]).map_err(error)?;
            self.manifest.approve(&event)?;
            out.push(serde_json::json!({"id":event.id,"timestamp_utc":event.timestamp_utc,"role":event.role,"channel":event.channel,"snippet":event.text.chars().take(200).collect::<String>(),"supersedes":event.supersedes}));
        }
        Ok(serde_json::json!({"classification":"derived_context","results":out}))
    }
    pub fn read_event(&self, id: &str) -> Result<Event, String> {
        if !crate::model::token(id) {
            return Err("invalid event id".into());
        }
        let rows = self.db.query_rows_varchar(&format!(
            "SELECT event_json FROM events WHERE id={} LIMIT 1",
            literal(id)
        ))?;
        let row = rows.first().ok_or("event not found")?;
        let event: Event = serde_json::from_str(&row[0]).map_err(error)?;
        self.manifest.approve(&event)?;
        Ok(event)
    }
}

#[cfg(test)]
mod tests {
    use super::ingest;
    use crate::model::{Channel, Role};
    use crate::policy::fixture::*;
    use crate::{Archive, Event, Manifest, digest};
    use std::collections::BTreeMap;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::DirBuilderExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const EVENT_LINE: &str = r#"{"id":"event-1","chat_id":"fixture","timestamp_utc":"2026-12-24T00:00:00Z","role":"assistant","channel":"final","text":"local fixture","evidence":[],"supersedes":null}"#;
    const EVENT_HASH: &str = "f96e29ebc6e3532f2d153c080fdac63e6ae62c9d8b8174bda66d2cb873b3b6d9";
    const CASE: &str = "store::tests::missing_duckdb_does_not_write_and_reingest_stays_immutable";

    fn snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
        let mut files = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let mut children: Vec<PathBuf> = fs::read_dir(&dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            children.sort();
            for path in children {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                if path.is_dir() {
                    files.push((format!("{rel}/"), Vec::new()));
                    stack.push(path);
                } else {
                    files.push((rel, fs::read(&path).unwrap()));
                }
            }
        }
        files.sort();
        files
    }

    fn paths(scratch: &Path) -> (PathBuf, PathBuf, PathBuf) {
        (
            scratch.join("root"),
            scratch.join("manifest.json"),
            scratch.join("events.jsonl"),
        )
    }

    fn run_case(case: &str, duckdb: &Path, scratch: &Path) -> std::process::Output {
        Command::new(std::env::current_exe().unwrap())
            .env("CHINWAG_ARCHIVE_PREFLIGHT", case)
            .env("CHINWAG_DUCKDB_LIB", duckdb)
            .env("CHINWAG_ARCHIVE_SCRATCH", scratch)
            .args(["--exact", CASE])
            .output()
            .unwrap()
    }

    #[test]
    fn missing_duckdb_does_not_write_and_reingest_stays_immutable() {
        if let Ok(case) = std::env::var("CHINWAG_ARCHIVE_PREFLIGHT") {
            let scratch = PathBuf::from(std::env::var("CHINWAG_ARCHIVE_SCRATCH").unwrap());
            let (root, manifest_path, events_path) = paths(&scratch);
            let manifest: Manifest =
                serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
            let result = ingest(&policy(), &manifest, &events_path, &root);
            if case == "missing" {
                let error = result.expect_err("missing DuckDB must fail");
                assert!(
                    error.contains("DuckDB") && error.contains("CHINWAG_DUCKDB_LIB"),
                    "{error}"
                );
                assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
                return;
            }
            assert_eq!(case, "present");
            result.expect("DuckDB present must ingest into the same root");
            let archive = Archive::open(&policy(), &root).unwrap();
            let found = archive.search("local fixture", 1).unwrap();
            assert_eq!(found["results"][0]["id"], "event-1");
            let event = archive.read_event("event-1").unwrap();
            assert_eq!(event.text, "local fixture");
            assert_eq!(event.chat_id, "fixture");
            let before = snapshot(&root);
            let again = ingest(&policy(), &manifest, &events_path, &root).unwrap_err();
            assert!(again.contains("immutable"), "{again}");
            assert_eq!(snapshot(&root), before);
            return;
        }

        assert_eq!(digest(EVENT_LINE.as_bytes()), EVENT_HASH);
        let event: Event = serde_json::from_str(EVENT_LINE).unwrap();
        assert_eq!(event.canonical().unwrap(), EVENT_LINE);
        assert_eq!(event.role, Role::Assistant);
        assert_eq!(event.channel, Channel::Final);

        let tmp = PathBuf::from(std::env::var("TMPDIR").expect("TMPDIR"))
            .canonicalize()
            .unwrap();
        let scratch = tmp.join(format!(
            "archive-preflight-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&scratch).unwrap();
        let (root, manifest_path, events_path) = paths(&scratch);
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::write(&events_path, format!("{EVENT_LINE}\n")).unwrap();
        let manifest = Manifest {
            schema: 1,
            dataset_id: "fixture".into(),
            bucket: BUCKET.into(),
            account_id: ACCOUNT.into(),
            coordinator_chat_id: "fixture".into(),
            approved_events: BTreeMap::from([("event-1".into(), EVENT_HASH.into())]),
        };
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();

        let missing = scratch.join("missing-libduckdb");
        let missing_run = run_case("missing", &missing, &scratch);
        assert!(
            missing_run.status.success(),
            "missing library: {}",
            String::from_utf8_lossy(&missing_run.stderr)
        );
        assert_eq!(
            fs::read_dir(&root).unwrap().count(),
            0,
            "root must stay empty"
        );

        let duckdb = [
            "/opt/homebrew/opt/duckdb/lib/libduckdb.dylib",
            "/opt/homebrew/lib/libduckdb.dylib",
            "/usr/local/opt/duckdb/lib/libduckdb.dylib",
            "/usr/local/lib/libduckdb.dylib",
        ]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .expect("a DuckDB shared library");
        let present = run_case("present", &duckdb, &scratch);
        assert!(
            present.status.success(),
            "present library: {}",
            String::from_utf8_lossy(&present.stderr)
        );
        assert!(fs::read_dir(&root).unwrap().next().is_some());
        let _ = fs::remove_dir_all(&scratch);
    }
}
