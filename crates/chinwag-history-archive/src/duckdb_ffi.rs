// Copyright (c) 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
// Reused from chinwag-training-lake/src/duckdb_ffi.rs; limited to archive needs.
use std::ffi::{CStr, CString, c_char, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::OnceLock;

pub type IdxT = u64;

#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum DuckDbState {
    DuckDBSuccess = 0,
    #[allow(dead_code)] // Returned by the C ABI rather than constructed in Rust.
    DuckDBError = 1,
}

#[repr(C)]
pub struct DuckDbResult {
    pub deprecated_column_count: IdxT,
    pub deprecated_row_count: IdxT,
    pub deprecated_rows_changed: IdxT,
    pub deprecated_columns: *mut c_void,
    pub deprecated_error_message: *mut c_char,
    pub internal_data: *mut c_void,
}

impl Default for DuckDbResult {
    fn default() -> Self {
        Self {
            deprecated_column_count: 0,
            deprecated_row_count: 0,
            deprecated_rows_changed: 0,
            deprecated_columns: ptr::null_mut(),
            deprecated_error_message: ptr::null_mut(),
            internal_data: ptr::null_mut(),
        }
    }
}

pub type DuckDbDatabase = *mut c_void;
pub type DuckDbConnection = *mut c_void;

#[cfg_attr(target_os = "linux", link(name = "dl"))]
unsafe extern "C" {
    fn dlopen(path: *const c_char, flags: i32) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlerror() -> *const c_char;
    fn dlclose(handle: *mut c_void) -> i32;
}

fn loader_error() -> String {
    // SAFETY: copy the thread-local diagnostic before another loader call.
    unsafe {
        let error = dlerror();
        if error.is_null() {
            "unknown loader error".into()
        } else {
            CStr::from_ptr(error).to_string_lossy().into_owned()
        }
    }
}

// Keep each C symbol and its duckdb.h ABI together. The successful handle stays
// open for the process lifetime, including while other threads drop connections.
macro_rules! duckdb_api {
    ($($name:ident: $ty:ty),+ $(,)?) => {
        struct DuckDbApi {
            $($name: $ty,)+
        }

        impl DuckDbApi {
            fn load(path: &Path) -> Result<Self, String> {
                let path = CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
                const RTLD_NOW: i32 = 2;
                #[cfg(target_vendor = "apple")]
                const RTLD_LOCAL: i32 = 4;
                #[cfg(not(target_vendor = "apple"))]
                const RTLD_LOCAL: i32 = 0;
                // SAFETY: path and all symbol names are NUL-terminated. Only
                // non-null symbols from this handle are cast to their C ABI.
                unsafe {
                    let handle = dlopen(path.as_ptr(), RTLD_NOW | RTLD_LOCAL);
                    if handle.is_null() {
                        return Err(loader_error());
                    }
                    Ok(Self {
                        $($name: {
                            let symbol = dlsym(handle, concat!(stringify!($name), "\0").as_ptr().cast());
                            if symbol.is_null() {
                                let error = loader_error();
                                dlclose(handle);
                                return Err(format!("{}: {error}", stringify!($name)));
                            }
                            std::mem::transmute::<*mut c_void, $ty>(symbol)
                        },)+
                    })
                }
            }
        }
    };
}

duckdb_api! {
    duckdb_open: unsafe extern "C" fn(*const c_char, *mut DuckDbDatabase) -> DuckDbState,
    duckdb_close: unsafe extern "C" fn(*mut DuckDbDatabase),
    duckdb_connect: unsafe extern "C" fn(DuckDbDatabase, *mut DuckDbConnection) -> DuckDbState,
    duckdb_disconnect: unsafe extern "C" fn(*mut DuckDbConnection),
    duckdb_query: unsafe extern "C" fn(DuckDbConnection, *const c_char, *mut DuckDbResult) -> DuckDbState,
    duckdb_destroy_result: unsafe extern "C" fn(*mut DuckDbResult),
    duckdb_result_error: unsafe extern "C" fn(*mut DuckDbResult) -> *const c_char,
    duckdb_row_count: unsafe extern "C" fn(*mut DuckDbResult) -> IdxT,
    duckdb_column_count: unsafe extern "C" fn(*mut DuckDbResult) -> IdxT,
    duckdb_value_varchar: unsafe extern "C" fn(*mut DuckDbResult, IdxT, IdxT) -> *mut c_char,
    duckdb_free: unsafe extern "C" fn(*mut c_void),
}

// Never give dyld a leaf name that it could resolve in the working directory.
fn duckdb_candidates() -> impl Iterator<Item = PathBuf> {
    let adjacent = std::env::current_exe()
        .ok()
        .filter(|exe| exe.is_absolute())
        .map(|exe| exe.with_file_name("libduckdb.dylib"));
    let candidates = [
        "/opt/homebrew/opt/duckdb/lib/libduckdb.dylib",
        "/opt/homebrew/lib/libduckdb.dylib",
        "/usr/local/opt/duckdb/lib/libduckdb.dylib",
        "/usr/local/lib/libduckdb.dylib",
        #[cfg(not(target_vendor = "apple"))]
        "libduckdb.so",
    ];
    adjacent.into_iter().chain(candidates.map(PathBuf::from))
}

fn load_duckdb() -> Result<DuckDbApi, String> {
    if let Some(path) = std::env::var_os("CHINWAG_DUCKDB_LIB") {
        let path = PathBuf::from(path);
        if !path.is_absolute() {
            return Err("CHINWAG_DUCKDB_LIB must be an absolute path".into());
        }
        if !path.is_file() {
            return Err(format!(
                "CHINWAG_DUCKDB_LIB must point to a DuckDB library file: {}",
                path.display()
            ));
        }
        return DuckDbApi::load(&path)
            .map_err(|e| format!("cannot load CHINWAG_DUCKDB_LIB {}: {e}", path.display()));
    }
    let mut errors = Vec::new();
    for path in duckdb_candidates() {
        match DuckDbApi::load(&path) {
            Ok(api) => return Ok(api),
            Err(error) => errors.push(format!("{}: {error}", path.display())),
        }
    }
    Err(format!(
        "History archive requires DuckDB. Install DuckDB or set CHINWAG_DUCKDB_LIB to its shared library. {}",
        errors.join("; ")
    ))
}

static API: OnceLock<Result<DuckDbApi, String>> = OnceLock::new();

/// Loads the DuckDB shared library without creating a database file.
pub(crate) fn ensure_loaded() -> Result<(), String> {
    match API.get_or_init(load_duckdb) {
        Ok(_) => Ok(()),
        Err(error) => Err(error.clone()),
    }
}

pub struct DuckDb {
    api: &'static DuckDbApi,
    db: DuckDbDatabase,
    conn: DuckDbConnection,
}

impl DuckDb {
    pub fn open(path: &Path) -> Result<Self, String> {
        let api = API
            .get_or_init(load_duckdb)
            .as_ref()
            .map_err(Clone::clone)?;
        let path_str = path
            .to_str()
            .ok_or_else(|| "Invalid UTF-8 path for DuckDB database".to_string())?;
        let c_path = CString::new(path_str).map_err(|e| format!("CString error: {e}"))?;
        let mut db: DuckDbDatabase = ptr::null_mut();
        let state = unsafe { (api.duckdb_open)(c_path.as_ptr(), &mut db) };
        if state != DuckDbState::DuckDBSuccess || db.is_null() {
            return Err(format!("duckdb_open failed for {}", path.display()));
        }
        let mut conn: DuckDbConnection = ptr::null_mut();
        let conn_state = unsafe { (api.duckdb_connect)(db, &mut conn) };
        if conn_state != DuckDbState::DuckDBSuccess || conn.is_null() {
            unsafe { (api.duckdb_close)(&mut db) };
            return Err(format!("duckdb_connect failed for {}", path.display()));
        }
        Ok(Self { api, db, conn })
    }

    pub fn execute(&self, sql: &str) -> Result<(), String> {
        let c_sql = CString::new(sql).map_err(|e| format!("SQL CString error: {e}"))?;
        let mut res = DuckDbResult::default();
        let state = unsafe { (self.api.duckdb_query)(self.conn, c_sql.as_ptr(), &mut res) };
        if state != DuckDbState::DuckDBSuccess {
            let err_msg = unsafe {
                let ptr = (self.api.duckdb_result_error)(&mut res);
                if ptr.is_null() {
                    "Unknown DuckDB query error".to_string()
                } else {
                    CStr::from_ptr(ptr).to_string_lossy().into_owned()
                }
            };
            unsafe { (self.api.duckdb_destroy_result)(&mut res) };
            return Err(format!("DuckDB SQL error: {err_msg}"));
        }
        unsafe { (self.api.duckdb_destroy_result)(&mut res) };
        Ok(())
    }

    pub fn query_rows_varchar(&self, sql: &str) -> Result<Vec<Vec<String>>, String> {
        let c_sql = CString::new(sql).map_err(|e| format!("SQL CString error: {e}"))?;
        let mut res = DuckDbResult::default();
        let state = unsafe { (self.api.duckdb_query)(self.conn, c_sql.as_ptr(), &mut res) };
        if state != DuckDbState::DuckDBSuccess {
            let err_msg = unsafe {
                let ptr = (self.api.duckdb_result_error)(&mut res);
                if ptr.is_null() {
                    "Unknown DuckDB query error".to_string()
                } else {
                    CStr::from_ptr(ptr).to_string_lossy().into_owned()
                }
            };
            unsafe { (self.api.duckdb_destroy_result)(&mut res) };
            return Err(format!("DuckDB SQL error: {err_msg}"));
        }
        let rows = unsafe { (self.api.duckdb_row_count)(&mut res) };
        let cols = unsafe { (self.api.duckdb_column_count)(&mut res) };
        let mut out = Vec::with_capacity(rows as usize);
        for r in 0..rows {
            let mut row_vec = Vec::with_capacity(cols as usize);
            for c in 0..cols {
                let val_str = unsafe {
                    let ptr = (self.api.duckdb_value_varchar)(&mut res, c, r);
                    if ptr.is_null() {
                        String::new()
                    } else {
                        let s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
                        (self.api.duckdb_free)(ptr as *mut c_void);
                        s
                    }
                };
                row_vec.push(val_str);
            }
            out.push(row_vec);
        }
        unsafe { (self.api.duckdb_destroy_result)(&mut res) };
        Ok(out)
    }
}

impl Drop for DuckDb {
    fn drop(&mut self) {
        unsafe {
            if !self.conn.is_null() {
                (self.api.duckdb_disconnect)(&mut self.conn);
            }
            if !self.db.is_null() {
                (self.api.duckdb_close)(&mut self.db);
            }
        }
    }
}

#[test]
fn missing_override_fails_closed_even_with_system_duckdb() {
    // Isolate both the process environment and the OnceLock from other tests.
    let exe = std::env::current_exe().unwrap();
    let missing = exe.join("missing-duckdb");
    if std::env::var_os("CHINWAG_DUCKDB_LIB").as_deref() == Some(missing.as_os_str()) {
        let Err(error) = DuckDb::open(Path::new(":memory:")) else {
            panic!("invalid override fell through to system DuckDB");
        };
        assert!(error.contains("CHINWAG_DUCKDB_LIB") && error.contains("missing-duckdb"));
        return;
    }
    assert!(
        std::process::Command::new(exe)
            .env("CHINWAG_DUCKDB_LIB", missing)
            .args([
                "--exact",
                "duckdb_ffi::missing_override_fails_closed_even_with_system_duckdb"
            ])
            .status()
            .unwrap()
            .success()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn apple_candidates_and_override_never_search_the_working_directory() {
    use std::{fs, process::Command};
    const CHILD: &str = "CHINWAG_TEST_DUCKDB_CHILD";
    if let Ok(case) = std::env::var(CHILD) {
        let candidates = duckdb_candidates().collect::<Vec<_>>();
        assert!(!candidates.is_empty() && candidates.iter().all(|p| p.is_absolute()));
        let result = load_duckdb();
        match case.as_str() {
            "relative" => assert_eq!(
                result.err().as_deref(),
                Some("CHINWAG_DUCKDB_LIB must be an absolute path")
            ),
            "absolute" => assert!(result.err().unwrap().contains("duckdb_open")),
            "default" => (), // A system installation is optional.
            _ => unreachable!(),
        }
        return;
    }
    let dir = std::env::temp_dir().join(format!("duckdb-decoy-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let dir = dir.canonicalize().unwrap();
    let decoy = dir.join("libduckdb.dylib");
    // An empty dylib is loadable but exports no DuckDB functions. Trace the
    // actual load, even if symbol lookup immediately closes the handle.
    assert!(
        Command::new("cc")
            .args(["-dynamiclib", "-x", "c", "/dev/null", "-o"])
            .arg(&decoy)
            .status()
            .unwrap()
            .success()
    );
    for case in ["absolute", "relative", "default"] {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .current_dir(&dir)
            .args(["--exact", std::thread::current().name().unwrap()])
            .env(CHILD, case)
            .env("DYLD_PRINT_LIBRARIES", "1")
            .env_remove("CHINWAG_DUCKDB_LIB");
        if case == "relative" {
            child.env("CHINWAG_DUCKDB_LIB", "libduckdb.dylib");
        } else if case == "absolute" {
            child.env("CHINWAG_DUCKDB_LIB", &decoy);
        }
        let output = child.output().unwrap();
        let trace = String::from_utf8_lossy(&output.stderr);
        let log = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && log.contains("1 passed"),
            "{case}: {log} {trace}"
        );
        assert_eq!(
            trace.contains(decoy.to_str().unwrap()),
            case == "absolute",
            "{case}: {trace}"
        );
    }
    fs::remove_dir_all(dir).unwrap();
}
