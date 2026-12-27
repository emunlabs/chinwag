#![forbid(unsafe_code)]

//! Implementation of `chinwag openspec`, `chinwag plugin` (detached `Ed25519` `.cwplugin`
//! manifest signature verification against `.chinwag/allowed_signers` + customer trusted
//! issuer policy), `chinwag cwcard`, `chinwag bond`, and `chinwag a509`.

use crate::bus_run;
use chinwag_cli::execution_binding::{
    ExecutionAuthority, RepoSelectors, RepositorySelection, StoreSelector,
    WorkspaceExecutionBinding, bind_execution, select_repository,
};
use iroh::{EndpointId, SecretKey, Signature};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Deserialize)]
struct PluginPolicyFile {
    #[serde(default)]
    trusted_issuers: Vec<String>,
}

fn load_trusted_issuers(repo_root: &Path) -> Vec<String> {
    let mut candidates = vec![repo_root.join(".chinwag/plugin-policy.toml")];
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        candidates.push(PathBuf::from(home).join(".chinwag/plugin-policy.toml"));
    }
    for path in candidates {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(parsed) = toml::from_str::<PluginPolicyFile>(&raw)
            && !parsed.trusted_issuers.is_empty()
        {
            return parsed
                .trusted_issuers
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    Vec::new()
}

fn verify_trusted_issuer(repo_root: &Path, issuer: &str) -> Result<(), String> {
    let clean = issuer.trim();
    if clean.is_empty() {
        return Err("issuer must not be empty".to_string());
    }
    let trusted = load_trusted_issuers(repo_root);
    if !trusted.is_empty()
        && !trusted
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(clean))
    {
        return Err(format!(
            "issuer `{clean}` is not permitted by plugin-policy.toml trusted_issuers"
        ));
    }
    Ok(())
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = args[i].strip_prefix(&prefix) {
            return Some(rest.to_string());
        }
        i += 1;
    }
    None
}

/// Resolve one ordinary repository selection; it does not grant task authority.
fn explicit_repo_selector(args: &[String]) -> Result<Option<PathBuf>, String> {
    let mut explicit = None;
    let mut i = 0;
    while i < args.len() {
        let value = if args[i] == "--repo" {
            i += 1;
            Some(
                args.get(i)
                    .ok_or("--repo requires an absolute path")?
                    .as_str(),
            )
        } else {
            args[i].strip_prefix("--repo=")
        };
        if let Some(value) = value
            && (value.is_empty()
                || value.starts_with("--")
                || explicit.replace(PathBuf::from(value)).is_some())
        {
            return Err("missing or duplicate --repo selector".into());
        }
        i += 1;
    }
    Ok(explicit)
}

pub(crate) fn select_cli_repository(args: &[String]) -> Result<RepositorySelection, String> {
    let explicit = explicit_repo_selector(args)?;
    let environment = std::env::var_os("CHINWAG_REPO_ROOT");
    let cwd = std::env::current_dir()
        .or_else(|error| {
            explicit
                .clone()
                .or_else(|| environment.as_ref().map(PathBuf::from))
                .ok_or(error)
        })
        .map_err(|e| e.to_string())?;
    select_repository(RepoSelectors {
        explicit_repo: explicit.as_deref(),
        environment_repo: environment.as_deref(),
        cwd: &cwd,
    })
    .map_err(|e| e.to_string())
}

fn validate_selected_args(selection: &RepositorySelection, args: &[String]) -> Result<(), String> {
    selection.revalidate().map_err(|e| e.to_string())?;
    if let Some(explicit) = explicit_repo_selector(args)?
        && explicit != selection.root()
    {
        return Err("request selector differs from the retained repository selection".into());
    }
    Ok(())
}

fn report_binding_refusal(
    args: &[String],
    message: &str,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    if has_json_flag(args) {
        let _ = writeln!(
            stdout,
            "{}",
            json!({"ok": false, "disposition": "HELD", "error": message})
        );
    } else {
        let _ = writeln!(stderr, "repository binding held: {message}");
    }
    2
}

fn selected_cli(
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    run: fn(&RepositorySelection, &[String], &mut dyn Write, &mut dyn Write) -> u8,
) -> u8 {
    match select_cli_repository(args) {
        Ok(selection) => run(&selection, args, stdout, stderr),
        Err(error) => report_binding_refusal(args, &error, stdout, stderr),
    }
}

/// The same pre-effect boundary is used by production commands and private tests.
/// A selection, matching pathname or request flag cannot supply this capability.
pub(crate) fn with_feature_task_effect<T>(
    selection: &RepositorySelection,
    binding: &WorkspaceExecutionBinding,
    authority: &ExecutionAuthority<'_>,
    effect: impl FnOnce(&WorkspaceExecutionBinding) -> T,
) -> Result<T, String> {
    selection.revalidate().map_err(|e| e.to_string())?;
    binding.revalidate(authority).map_err(|e| e.to_string())?;
    if selection.root() != binding.execution_root() {
        return Err("feature selection differs from the approved execution root".into());
    }
    Ok(effect(binding))
}

fn admit_feature_effect(
    selection: &RepositorySelection,
    context: Option<(&WorkspaceExecutionBinding, &ExecutionAuthority<'_>)>,
) -> Result<(), String> {
    match context {
        Some((binding, authority)) => {
            with_feature_task_effect(selection, binding, authority, |_| ())
        }
        None => {
            let authority = ExecutionAuthority::unsupported();
            bind_execution(
                selection,
                StoreSelector {
                    explicit_crdb: None,
                },
                &authority,
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
        }
    }
}

fn has_json_flag(args: &[String]) -> bool {
    args.iter().any(|a| a == "--json")
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn hex_to_64_bytes(hex_str: &str) -> Option<[u8; 64]> {
    if hex_str.len() != 128 || !hex_str.is_ascii() {
        return None;
    }
    let mut out = [0u8; 64];
    for (i, slot) in out.iter_mut().enumerate() {
        let byte = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16).ok()?;
        *slot = byte;
    }
    Some(out)
}

/// `chinwag openspec status | validate | archive`
pub fn run_openspec_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    selected_cli(args, stdout, stderr, run_openspec_cli_with_selection)
}

pub(crate) fn run_openspec_cli_with_selection(
    selection: &RepositorySelection,
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    run_openspec_cli_in_context(selection, args, None, stdout, stderr)
}

#[allow(dead_code)]
pub(crate) fn run_openspec_cli_with_binding(
    selection: &RepositorySelection,
    args: &[String],
    binding: &WorkspaceExecutionBinding,
    authority: &ExecutionAuthority<'_>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    run_openspec_cli_in_context(selection, args, Some((binding, authority)), stdout, stderr)
}

fn run_openspec_cli_in_context(
    selection: &RepositorySelection,
    args: &[String],
    context: Option<(&WorkspaceExecutionBinding, &ExecutionAuthority<'_>)>,
    stdout: &mut dyn Write,
    _stderr: &mut dyn Write,
) -> u8 {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("status");
    if let Err(error) = validate_selected_args(selection, args) {
        return report_binding_refusal(args, &error, stdout, _stderr);
    }
    let repo_root = selection.root();
    if sub == "archive"
        && let Err(error) = admit_feature_effect(selection, context)
    {
        return report_binding_refusal(args, &error, stdout, _stderr);
    }
    let is_json = has_json_flag(args);
    let docs_dir = repo_root.join("docs");
    let tasks_md = repo_root.join("TASKS.md");

    let mut specs = Vec::new();
    if let Ok(entries) = fs::read_dir(&docs_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("md")
                && let Some(name) = p.file_name().and_then(|n| n.to_str())
            {
                let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                specs.push(json!({
                    "spec": name,
                    "path": p.to_string_lossy(),
                    "bytes": size,
                    "valid": size > 0
                }));
            }
        }
    }
    specs.sort_by(|a, b| {
        a.get("spec")
            .and_then(|v| v.as_str())
            .cmp(&b.get("spec").and_then(|v| v.as_str()))
    });

    let tasks_present =
        fs::symlink_metadata(&tasks_md).is_ok_and(|metadata| metadata.file_type().is_file());
    match sub {
        "validate" | "check" => {
            let ok = tasks_present && !specs.is_empty();
            if is_json {
                let payload = json!({
                    "ok": ok,
                    "command": "chinwag openspec validate",
                    "source_qualification": "LegacyUnqualified",
                    "task_authority": false,
                    "repo_root": repo_root.to_string_lossy(),
                    "tasks_md_valid": tasks_present,
                    "spec_count": specs.len(),
                    "specs": specs,
                    "invariants": ["INV-TASKS-MD-01", "INV-OPENSPEC-01"]
                });
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                let _ = writeln!(
                    stdout,
                    "chinwag openspec validate: {} spec(s) verified, TASKS.md={}",
                    specs.len(),
                    tasks_present
                );
            }
            if ok { 0 } else { 1 }
        }
        "archive" => {
            if let Err(error) = admit_feature_effect(selection, context) {
                return report_binding_refusal(args, &error, stdout, _stderr);
            }
            let archive_dir = repo_root.join(".chinwag").join("openspec-archive");
            let snapshot_path = archive_dir.join("tasks-snapshot.md");
            let copied = if !tasks_present {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "selected legacy document is absent",
                ))
            } else {
                fs::create_dir_all(&archive_dir)
                    .and_then(|_| fs::copy(&tasks_md, &snapshot_path).map(|_| ()))
            };
            if let Err(error) = copied {
                if is_json {
                    let _ = writeln!(
                        stdout,
                        "{}",
                        json!({"ok": false, "command": "chinwag openspec archive", "disposition": "UNKNOWN", "task_authority": false, "error": error.to_string()})
                    );
                } else {
                    let _ = writeln!(_stderr, "archive outcome unknown: {error}");
                }
                return 1;
            }
            if is_json {
                let payload = json!({
                    "ok": true,
                    "command": "chinwag openspec archive",
                    "source_qualification": "LegacyUnqualified",
                    "task_authority": false,
                    "snapshot_path": snapshot_path.to_string_lossy(),
                    "spec_count": specs.len()
                });
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                let _ = writeln!(
                    stdout,
                    "chinwag openspec archive: archived TASKS.md snapshot to {}",
                    snapshot_path.display()
                );
            }
            0
        }
        _ => {
            if is_json {
                let payload = json!({
                    "ok": true,
                    "command": "chinwag openspec status",
                    "source_qualification": "LegacyUnqualified",
                    "task_authority": false,
                    "repo_root": repo_root.to_string_lossy(),
                    "tasks_md": tasks_md.to_string_lossy(),
                    "tasks_md_present": tasks_present,
                    "spec_count": specs.len(),
                    "specs": specs
                });
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                let _ = writeln!(
                    stdout,
                    "Chinwag OpenSpec Status ({} active specs in {}):\n  - Legacy document: {} (present={})",
                    specs.len(),
                    docs_dir.display(),
                    tasks_md.display(),
                    tasks_present
                );
                for s in &specs {
                    if let Some(name) = s.get("spec").and_then(|v| v.as_str()) {
                        let bytes = s.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
                        let _ = writeln!(stdout, "  - {name} ({bytes} bytes)");
                    }
                }
            }
            0
        }
    }
}

fn jcs_sorted_object(obj: &serde_json::Map<String, Value>, omit: &[&str]) -> Option<String> {
    let sorted: std::collections::BTreeMap<&str, &Value> = obj
        .iter()
        .filter(|(k, _)| !omit.contains(&k.as_str()))
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    serde_json::to_string(&sorted).ok()
}

fn canonical_plugin_manifest_payload(v: &Value) -> Option<String> {
    let obj = v.as_object()?;
    if obj.get("schema")?.as_str()? != "chinwag-plugin-manifest/v1" {
        return None;
    }
    let plugin_id = obj.get("plugin_id")?.as_str()?.trim();
    if plugin_id.is_empty() {
        return None;
    }
    let _display_name = obj.get("display_name")?.as_str()?;
    let _version = obj.get("version")?.as_str()?;
    let _monotonic_seq = obj.get("monotonic_seq")?.as_u64()?;
    let _ui_mount = obj.get("ui_mount")?.as_str()?;
    let _seatbelt_profile = obj.get("seatbelt_profile")?.as_str()?;
    let issuer = obj
        .get("issuer")
        .or_else(|| obj.get("studio_issuer"))
        .and_then(Value::as_str)?
        .trim();
    if issuer.is_empty() {
        return None;
    }
    let signer_seat = obj.get("signer_seat")?.as_str()?.trim();
    if signer_seat.is_empty() {
        return None;
    }
    let _signer_pubkey = obj.get("signer_pubkey_ed25519")?.as_str()?;
    let _invariants = obj.get("invariants")?.as_array()?;
    let _egress = obj.get("egress_allowlist")?.as_array()?;

    let jcs = jcs_sorted_object(obj, &["payload_sha256", "signature_ed25519"])?;
    Some(format!("chinwag-plugin-manifest-sig-v2|{jcs}"))
}

fn sign_plugin_manifest(
    plugin_id: &str,
    display_name: &str,
    issuer: &str,
    version: &str,
    signer_seat: &str,
    secret: &SecretKey,
) -> Value {
    let pubkey_hex = secret.public().to_string();
    let slug = plugin_id
        .rsplit('.')
        .next()
        .unwrap_or(plugin_id)
        .to_ascii_lowercase();
    let mut base = json!({
        "schema": "chinwag-plugin-manifest/v1",
        "plugin_id": plugin_id,
        "display_name": display_name,
        "issuer": issuer,
        "version": version,
        "monotonic_seq": 1,
        "signer_seat": signer_seat.to_ascii_uppercase(),
        "signer_pubkey_ed25519": pubkey_hex,
        "ui_mount": format!("/plugins/{slug}"),
        "seatbelt_profile": "INV-PLUGIN-SEATBELT-01",
        "invariants": [
            "INV-PLUGIN-SIG-01",
            "INV-PLUGIN-SEATBELT-01",
            "INV-PLUGIN-EGRESS-01",
            "INV-PLUGIN-ENT-01"
        ],
        "egress_allowlist": []
    });
    let canonical = canonical_plugin_manifest_payload(&base).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let payload_sha256 = bytes_to_hex(&hasher.finalize());
    let sig = secret.sign(canonical.as_bytes());
    let sig_hex = bytes_to_hex(&sig.to_bytes());
    if let Some(obj) = base.as_object_mut() {
        obj.insert("payload_sha256".to_string(), json!(payload_sha256));
        obj.insert("signature_ed25519".to_string(), json!(sig_hex));
    }
    base
}

fn verify_ed25519_against_allowed_signers(
    repo_root: &Path,
    canonical: &str,
    signer_seat: &str,
    pub_hex: &str,
    sig_hex: &str,
) -> Result<(), String> {
    let pubkey: EndpointId = pub_hex
        .parse()
        .map_err(|_| "invalid signer_pubkey_ed25519".to_string())?;
    let sig_bytes =
        hex_to_64_bytes(sig_hex).ok_or_else(|| "invalid signature_ed25519 hex".to_string())?;
    let sig = Signature::from_bytes(&sig_bytes);

    pubkey
        .verify(canonical.as_bytes(), &sig)
        .map_err(|_| "Ed25519 signature verification failed".to_string())?;

    let _ = repo_root;
    let validator = chinwag_cli::seat_pubkey_registry::KeyBijectionValidator::load_configured()
        .map_err(|e| {
            format!(
                "external operator allowed_signers unavailable ({})",
                e.code()
            )
        })?;
    if !validator.verify(signer_seat, pubkey.as_bytes()) {
        return Err(format!(
            "signer_pubkey_ed25519 for {signer_seat} is not registered in external operator allowed_signers"
        ));
    }
    Ok(())
}

/// Cryptographically verifies a `.cwplugin` `manifest.json` against its detached `Ed25519`
/// signature, external operator `allowed_signers`, and the customer's trusted issuer policy.
pub fn verify_plugin_manifest_json(repo_root: &Path, raw_json: &str) -> Result<Value, String> {
    let v: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid manifest json: {e}"))?;
    let canonical = canonical_plugin_manifest_payload(&v)
        .ok_or_else(|| "missing required manifest fields".to_string())?;
    let issuer = v
        .get("issuer")
        .or_else(|| v.get("studio_issuer"))
        .and_then(Value::as_str)
        .unwrap_or("");
    verify_trusted_issuer(repo_root, issuer)?;

    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let expected_sha256 = bytes_to_hex(&hasher.finalize());

    let claimed_sha256 = v
        .get("payload_sha256")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "missing payload_sha256".to_string())?;
    if claimed_sha256 != expected_sha256 {
        return Err("payload_sha256 mismatch (manifest tampered)".to_string());
    }

    let pub_hex = v
        .get("signer_pubkey_ed25519")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "missing signer_pubkey_ed25519".to_string())?;
    let sig_hex = v
        .get("signature_ed25519")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "missing signature_ed25519".to_string())?;
    let signer_seat = v
        .get("signer_seat")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing signer_seat".to_string())?;

    verify_ed25519_against_allowed_signers(repo_root, &canonical, signer_seat, pub_hex, sig_hex)?;
    Ok(v)
}

fn discover_plugin_manifests(repo_root: &Path, filter_plugin: Option<&str>) -> Vec<PathBuf> {
    let plugins_dir = repo_root.join(".chinwag").join("plugins");
    let Ok(entries) = fs::read_dir(&plugins_dir) else {
        return Vec::new();
    };
    let mut manifests = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".cwplugin") {
            continue;
        }
        let stem = name.trim_end_matches(".cwplugin");
        if let Some(wanted) = filter_plugin
            && stem != wanted
            && name != wanted
        {
            continue;
        }
        manifests.push(p.join("manifest.json"));
    }
    manifests.sort();
    manifests
}

/// `chinwag plugin list | verify | inspect | init`
pub fn run_plugin_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    selected_cli(args, stdout, stderr, run_plugin_cli_with_selection)
}

pub(crate) fn run_plugin_cli_with_selection(
    selection: &RepositorySelection,
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    run_plugin_cli_in_context(selection, args, None, stdout, stderr)
}

#[allow(dead_code)]
pub(crate) fn run_plugin_cli_with_binding(
    selection: &RepositorySelection,
    args: &[String],
    binding: &WorkspaceExecutionBinding,
    authority: &ExecutionAuthority<'_>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    run_plugin_cli_in_context(selection, args, Some((binding, authority)), stdout, stderr)
}

fn run_plugin_cli_in_context(
    selection: &RepositorySelection,
    args: &[String],
    context: Option<(&WorkspaceExecutionBinding, &ExecutionAuthority<'_>)>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("list");
    if let Err(error) = validate_selected_args(selection, args) {
        return report_binding_refusal(args, &error, stdout, stderr);
    }
    let repo_root = selection.root();
    if sub == "init"
        && let Err(error) = admit_feature_effect(selection, context)
    {
        return report_binding_refusal(args, &error, stdout, stderr);
    }
    let is_json = has_json_flag(args);
    let plugin_filter = flag_value(args, "--plugin");

    if sub == "init" {
        let Some(plugin_id) = plugin_filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            let _ = writeln!(
                stderr,
                "chinwag plugin init: --plugin <plugin-id> is required"
            );
            return 2;
        };
        let Some(signer_seat) = flag_value(args, "--signer")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            let _ = writeln!(stderr, "chinwag plugin init: --signer <SEAT> is required");
            return 2;
        };
        let Some(issuer) = flag_value(args, "--issuer")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            let _ = writeln!(stderr, "chinwag plugin init: --issuer <ORG> is required");
            return 2;
        };
        let display_name = flag_value(args, "--name").unwrap_or_else(|| plugin_id.to_string());
        let version = flag_value(args, "--version").unwrap_or_else(|| "0.1.0".to_string());
        let secret = match bus_run::actor_signing_secret(&signer_seat) {
            Ok(s) => s,
            Err(error) => {
                let _ = writeln!(stderr, "plugin init: {error}");
                return 1;
            }
        };
        let signed_manifest = sign_plugin_manifest(
            plugin_id,
            &display_name,
            &issuer,
            &version,
            &signer_seat,
            &secret,
        );
        let dir = repo_root
            .join(".chinwag")
            .join("plugins")
            .join(format!("{plugin_id}.cwplugin"));
        let manifest_path = dir.join("manifest.json");
        if !manifest_path.exists() {
            let _ = fs::create_dir_all(&dir);
            if let Ok(text) = serde_json::to_string_pretty(&signed_manifest) {
                let _ = fs::write(&manifest_path, text);
            }
        }
    }

    let enterprise_policy = Path::new("/etc/chinwag/enterprise-policy.toml");
    let airgap_locked = if enterprise_policy.is_file() {
        fs::read_to_string(enterprise_policy)
            .map(|c| c.contains("allow = []"))
            .unwrap_or(false)
    } else {
        false
    };

    let manifest_paths = discover_plugin_manifests(repo_root, plugin_filter.as_deref());
    if manifest_paths.is_empty() {
        let plugins_dir = repo_root.join(".chinwag").join("plugins");
        if sub == "list" {
            let payload = json!({
                "ok": true,
                "command": "chinwag plugin list",
                "manifest_path": plugins_dir.to_string_lossy(),
                "plugins": []
            });
            if is_json {
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                let _ = writeln!(stdout, "Installed Chinwag Signed Plugins (.cwplugin): none");
            }
            return 0;
        }
        if is_json {
            let payload = json!({
                "ok": false,
                "command": format!("chinwag plugin {sub}"),
                "manifest_path": plugins_dir.to_string_lossy(),
                "ed25519_verified": false,
                "allowed_signers_verified": false,
                "error": "no .cwplugin bundles found under .chinwag/plugins/"
            });
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_default()
            );
        } else {
            let _ = writeln!(
                stderr,
                "chinwag plugin {sub}: no .cwplugin bundles found under {}",
                repo_root.join(".chinwag/plugins").display()
            );
        }
        return 1;
    }

    match sub {
        "verify" | "inspect" => {
            let mut results = Vec::new();
            let mut all_ok = !airgap_locked;
            for manifest_path in &manifest_paths {
                let raw = match fs::read_to_string(manifest_path) {
                    Ok(r) => r,
                    Err(e) => {
                        all_ok = false;
                        results.push(json!({
                            "ok": false,
                            "manifest_path": manifest_path.to_string_lossy(),
                            "ed25519_verified": false,
                            "allowed_signers_verified": false,
                            "error": format!("unreadable manifest.json: {e}")
                        }));
                        continue;
                    }
                };
                match verify_plugin_manifest_json(repo_root, &raw) {
                    Ok(manifest_val) => {
                        results.push(json!({
                            "ok": !airgap_locked,
                            "plugin_id": manifest_val["plugin_id"],
                            "version": manifest_val["version"],
                            "issuer": manifest_val.get("issuer").or_else(|| manifest_val.get("studio_issuer")),
                            "manifest_path": manifest_path.to_string_lossy(),
                            "payload_sha256": manifest_val["payload_sha256"],
                            "signer_seat": manifest_val["signer_seat"],
                            "signer_pubkey_ed25519": manifest_val["signer_pubkey_ed25519"],
                            "signature_ed25519": manifest_val["signature_ed25519"],
                            "ed25519_verified": true,
                            "allowed_signers_verified": true,
                            "enterprise_airgap_locked": airgap_locked,
                            "repo_root": repo_root.to_string_lossy(),
                        }));
                    }
                    Err(err_msg) => {
                        all_ok = false;
                        results.push(json!({
                            "ok": false,
                            "manifest_path": manifest_path.to_string_lossy(),
                            "ed25519_verified": false,
                            "allowed_signers_verified": false,
                            "error": err_msg
                        }));
                    }
                }
            }

            if results.len() == 1 {
                let mut single = results.remove(0);
                if let Some(obj) = single.as_object_mut() {
                    obj.insert(
                        "command".to_string(),
                        json!(format!("chinwag plugin {sub}")),
                    );
                }
                if is_json {
                    let _ = writeln!(
                        stdout,
                        "{}",
                        serde_json::to_string_pretty(&single).unwrap_or_default()
                    );
                } else if all_ok {
                    let _ = writeln!(
                        stdout,
                        "Chinwag Plugin Verifier ({sub}): {} v{} [signer: {} ✓allowed_signers]",
                        single["plugin_id"].as_str().unwrap_or("?"),
                        single["version"].as_str().unwrap_or("?"),
                        single["signer_seat"].as_str().unwrap_or("?"),
                    );
                } else {
                    let _ = writeln!(
                        stderr,
                        "chinwag plugin {sub} failed: {}",
                        single["error"].as_str().unwrap_or("verification failed")
                    );
                }
            } else {
                let payload = json!({
                    "ok": all_ok,
                    "command": format!("chinwag plugin {sub}"),
                    "ed25519_verified": all_ok,
                    "plugins": results
                });
                if is_json {
                    let _ = writeln!(
                        stdout,
                        "{}",
                        serde_json::to_string_pretty(&payload).unwrap_or_default()
                    );
                } else {
                    let _ = writeln!(
                        stdout,
                        "Chinwag Plugin Verifier ({sub}): verified {} plugin(s), all_ok={all_ok}",
                        manifest_paths.len()
                    );
                }
            }
            if all_ok { 0 } else { 1 }
        }
        _ => {
            let mut plugins = Vec::new();
            let mut all_ok = !airgap_locked;
            for manifest_path in &manifest_paths {
                let raw = fs::read_to_string(manifest_path).unwrap_or_default();
                let verified = verify_plugin_manifest_json(repo_root, &raw);
                let ok_sig = verified.is_ok();
                if !ok_sig {
                    all_ok = false;
                }
                let parsed: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
                let plugin_id = parsed
                    .get("plugin_id")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let version = parsed
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("0.0.0");
                let mount = parsed.get("ui_mount").and_then(Value::as_str).unwrap_or("");
                let sha = verified
                    .as_ref()
                    .ok()
                    .and_then(|v| v.get("payload_sha256").and_then(Value::as_str))
                    .unwrap_or("unverified");
                plugins.push(json!({
                    "plugin_id": plugin_id,
                    "version": version,
                    "mount": mount,
                    "manifest_path": manifest_path.to_string_lossy(),
                    "payload_sha256": sha,
                    "ed25519_verified": ok_sig,
                    "status": if airgap_locked {
                        "disabled_by_enterprise_policy"
                    } else if ok_sig {
                        "verified_ready"
                    } else {
                        "signature_invalid"
                    }
                }));
            }
            let payload = json!({
                "ok": all_ok,
                "command": "chinwag plugin list",
                "plugins": plugins
            });
            if is_json {
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                let _ = writeln!(stdout, "Installed Chinwag Signed Plugins (.cwplugin):");
                for p in &plugins {
                    let _ = writeln!(
                        stdout,
                        "  - {} v{} [mount: {}] [ed25519_verified={}]",
                        p["plugin_id"].as_str().unwrap_or("?"),
                        p["version"].as_str().unwrap_or("?"),
                        p["mount"].as_str().unwrap_or(""),
                        p["ed25519_verified"].as_bool().unwrap_or(false)
                    );
                }
            }
            if all_ok { 0 } else { 1 }
        }
    }
}

fn load_a509_roster_seats(repo_root: &Path, allowed_raw: &str) -> Vec<String> {
    let mut seats = BTreeSet::new();

    // 1. External operator offline-roster.json if present
    let roster_path = std::env::var("CHINWAG_OFFLINE_ROSTER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .filter(|h| !h.trim().is_empty())
                .map(|h| PathBuf::from(h).join(".chinwag/offline-roster.json"))
        });
    if let Some(path) = roster_path
        && let Ok(raw) = fs::read_to_string(path)
        && let Ok(parsed) = serde_json::from_str::<Value>(&raw)
        && let Some(entries) = parsed
            .get("entries")
            .or_else(|| parsed.get("seats"))
            .and_then(Value::as_array)
    {
        for entry in entries {
            if let Some(seat) = entry
                .get("seat")
                .or_else(|| entry.get("name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                seats.insert(seat.to_ascii_lowercase());
            }
        }
    }

    // 2. Fallback/supplement from allowed_signers seat annotations
    if seats.is_empty() {
        for (seat_opt, _) in chinwag_swarm::identity::parse_allowed_signers(allowed_raw) {
            if let Some(seat) = seat_opt
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
            {
                seats.insert(seat);
            }
        }
    }

    // 3. Optional workspace fleet.toml seats
    if seats.is_empty()
        && let Ok(raw) = fs::read_to_string(repo_root.join(".chinwag/fleet.toml"))
        && let Ok(parsed) = toml::from_str::<toml::Value>(&raw)
        && let Some(tbl) = parsed.get("seats").and_then(toml::Value::as_table)
    {
        for seat in tbl.keys() {
            seats.insert(seat.trim().to_ascii_lowercase());
        }
    }

    seats.into_iter().collect()
}

/// `chinwag a509 inspect | verify [--seat <SEAT>]`
pub fn run_a509_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    selected_cli(args, stdout, stderr, run_a509_cli_with_selection)
}

pub(crate) fn run_a509_cli_with_selection(
    selection: &RepositorySelection,
    args: &[String],
    stdout: &mut dyn Write,
    _stderr: &mut dyn Write,
) -> u8 {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("verify");
    if let Err(error) = validate_selected_args(selection, args) {
        return report_binding_refusal(args, &error, stdout, _stderr);
    }
    let repo_root = selection.root();
    let is_json = has_json_flag(args);
    let seat_filter = flag_value(args, "--seat").map(|s| s.trim().to_ascii_lowercase());
    let allowed_signers_path = chinwag_cli::seat_pubkey_registry::configured_allowed_signers_path()
        .unwrap_or_else(|_| PathBuf::from("<unconfigured-external-allowed_signers>"));
    let allowed_raw = chinwag_cli::seat_pubkey_registry::read_operator_allowed_signers_text(
        &allowed_signers_path,
    )
    .unwrap_or_default();
    let public_entries = allowed_raw
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .count();
    let seats: Vec<String> = load_a509_roster_seats(repo_root, &allowed_raw)
        .into_iter()
        .filter(|s| seat_filter.as_deref().is_none_or(|f| f == s))
        .collect();
    let seat_records: Vec<_> = seats
        .iter()
        .map(|seat| {
            json!({
                "seat": seat.to_ascii_uppercase(),
                "did": format!("did:chinwag:a509:{seat}"),
                "iroh_endpoint_id": null,
                "verified": false,
                "disposition": "UNSUPPORTED",
                "private_keys_read": false
            })
        })
        .collect();
    let all_verified = false;

    if is_json {
        let payload = json!({
            "ok": all_verified,
            "command": format!("chinwag a509 {sub}"),
            "allowed_signers": allowed_signers_path.to_string_lossy(),
            "seat_count": seat_records.len(),
            "public_signer_entries": public_entries,
            "private_keys_read": false,
            "disposition": "UNSUPPORTED",
            "reason": "Public metadata only; private signing identity validation requires a supported admitted adapter",
            "seats": seat_records
        });
        let _ = writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
    } else {
        let _ = writeln!(
            stdout,
            "Chinwag A.509 public signer metadata: {public_entries} entry(s) in {}. Private identity validation is UNSUPPORTED; no private keys were read.",
            allowed_signers_path.display()
        );
        for rec in &seat_records {
            let seat = rec.get("seat").and_then(|v| v.as_str()).unwrap_or("?");
            let ep = rec
                .get("iroh_endpoint_id")
                .and_then(|v| v.as_str())
                .unwrap_or("missing");
            let short_ep = if ep.len() >= 12 { &ep[..12] } else { ep };
            let ok = rec
                .get("verified")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let badge = if ok { "OK" } else { "UNVERIFIED" };
            let _ = writeln!(
                stdout,
                "  [{badge}] {seat:<10} did:chinwag:a509:{:<10} iroh:{short_ep}.. (allowed_signers={ok})",
                seat.to_ascii_lowercase()
            );
        }
    }
    if all_verified { 0 } else { 1 }
}

fn canonical_cwcard_payload(v: &Value) -> Option<String> {
    let obj = v.as_object()?;
    if obj.get("schema")?.as_str()? != "chinwag-cwcard-envelope/v1" {
        return None;
    }
    let _card_id = obj.get("card_id")?.as_str()?;
    let _edition = obj.get("edition")?.as_str()?;
    let issuer = obj
        .get("issuer")
        .or_else(|| obj.get("studio_issuer"))
        .and_then(Value::as_str)?
        .trim();
    if issuer.is_empty() {
        return None;
    }
    let _hpke_kem = obj.get("hpke_kem")?.as_str()?;
    let _hpke_aead = obj.get("hpke_aead")?.as_str()?;
    let _ciphertext_blake3 = obj.get("ciphertext_blake3")?.as_str()?;
    let signer_seat = obj.get("signer_seat")?.as_str()?.trim();
    if signer_seat.is_empty() {
        return None;
    }
    let _signer_pubkey = obj.get("signer_pubkey_ed25519")?.as_str()?;

    let jcs = jcs_sorted_object(obj, &["payload_sha256", "signature_ed25519"])?;
    Some(format!("chinwag-cwcard-envelope-sig-v1|{jcs}"))
}

fn sign_cwcard_envelope(
    card_id: &str,
    edition: &str,
    issuer: &str,
    signer_seat: &str,
    secret: &SecretKey,
) -> Value {
    let pubkey_hex = secret.public().to_string();
    let mut base = json!({
        "schema": "chinwag-cwcard-envelope/v1",
        "card_id": card_id,
        "edition": edition,
        "issuer": issuer,
        "hpke_kem": "X25519-HKDF-SHA256",
        "hpke_kdf": "HKDF-SHA256",
        "hpke_aead": "ChaCha20Poly1305",
        "ciphertext_blake3": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "signer_seat": signer_seat.to_ascii_uppercase(),
        "signer_pubkey_ed25519": pubkey_hex
    });
    let canonical = canonical_cwcard_payload(&base).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let payload_sha256 = bytes_to_hex(&hasher.finalize());
    let sig = secret.sign(canonical.as_bytes());
    let sig_hex = bytes_to_hex(&sig.to_bytes());
    if let Some(obj) = base.as_object_mut() {
        obj.insert("payload_sha256".to_string(), json!(payload_sha256));
        obj.insert("signature_ed25519".to_string(), json!(sig_hex));
    }
    base
}

pub fn verify_cwcard_json(repo_root: &Path, raw_json: &str) -> Result<Value, String> {
    let v: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid cwcard json: {e}"))?;
    let canonical =
        canonical_cwcard_payload(&v).ok_or_else(|| "missing required cwcard fields".to_string())?;
    let issuer = v
        .get("issuer")
        .or_else(|| v.get("studio_issuer"))
        .and_then(Value::as_str)
        .unwrap_or("");
    verify_trusted_issuer(repo_root, issuer)?;

    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let expected_sha256 = bytes_to_hex(&hasher.finalize());

    let claimed_sha256 = v
        .get("payload_sha256")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "missing payload_sha256".to_string())?;
    if claimed_sha256 != expected_sha256 {
        return Err("payload_sha256 mismatch (cwcard envelope tampered)".to_string());
    }

    let pub_hex = v
        .get("signer_pubkey_ed25519")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "missing signer_pubkey_ed25519".to_string())?;
    let sig_hex = v
        .get("signature_ed25519")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "missing signature_ed25519".to_string())?;
    let signer_seat = v
        .get("signer_seat")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing signer_seat".to_string())?;

    verify_ed25519_against_allowed_signers(repo_root, &canonical, signer_seat, pub_hex, sig_hex)?;
    Ok(v)
}

/// Canonical `chinwag-cwcard-envelope/v2` PQ signing payload (`ML-DSA-65` + `X-Wing 0x647a` / `ML-KEM-768 0x0041`).
#[allow(dead_code)]
pub fn canonical_cwcard_v2_payload(v: &Value) -> Option<String> {
    let obj = v.as_object()?;
    if obj.get("schema")?.as_str()? != "chinwag-cwcard-envelope/v2" {
        return None;
    }
    let _card_id = obj.get("card_id")?.as_str()?;
    let _edition = obj.get("edition")?.as_str()?;
    let issuer = obj
        .get("issuer")
        .or_else(|| obj.get("studio_issuer"))
        .and_then(Value::as_str)?
        .trim();
    if issuer.is_empty() {
        return None;
    }
    let kem = obj.get("hpke_kem")?.as_str()?;
    if kem != "X25519-MLKEM768 (0x647a)" && kem != "ML-KEM-768 (0x0041)" {
        return None;
    }
    let _hpke_aead = obj.get("hpke_aead")?.as_str()?;
    let _ciphertext_blake3 = obj.get("ciphertext_blake3")?.as_str()?;
    let signer_seat = obj.get("signer_seat")?.as_str()?.trim();
    if signer_seat.is_empty() {
        return None;
    }
    let _signer_key_id = obj.get("signer_key_id")?.as_str()?;
    let jcs = jcs_sorted_object(obj, &["payload_sha256", "signature_mldsa65_b64url"])?;
    Some(format!("chinwag-cwcard-envelope-sig-v2|{jcs}"))
}

/// Signs a `chinwag-cwcard-envelope/v2` JSON envelope using `ML-DSA-65` and a PQ/Hybrid HPKE KEM tag.
#[allow(dead_code)]
pub fn sign_cwcard_envelope_v2(
    card_id: &str,
    edition: &str,
    issuer: &str,
    signer_seat: &str,
    hpke_kem_label: &str,
    seed: &chinwag_pqc::mldsa::MlDsa65Seed,
) -> Result<Value, String> {
    if hpke_kem_label != "X25519-MLKEM768 (0x647a)" && hpke_kem_label != "ML-KEM-768 (0x0041)" {
        return Err("unsupported PQ hpke_kem label for cwcard v2".into());
    }
    if issuer.trim().is_empty() || signer_seat.trim().is_empty() {
        return Err("issuer and signer_seat must not be empty".into());
    }
    let pk = seed.verifying_key();
    let key_id_hex = hex::encode(pk.key_id());
    let mut base = json!({
        "schema": "chinwag-cwcard-envelope/v2",
        "card_id": card_id,
        "edition": edition,
        "issuer": issuer,
        "hpke_kem": hpke_kem_label,
        "hpke_kdf": "HKDF-SHA256",
        "hpke_aead": "ChaCha20Poly1305",
        "ciphertext_blake3": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "signer_seat": signer_seat.to_ascii_uppercase(),
        "signer_key_id": key_id_hex
    });
    let canonical = canonical_cwcard_v2_payload(&base).ok_or("failed canonical cwcard v2")?;
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let payload_sha256 = bytes_to_hex(&hasher.finalize());
    let sig = seed
        .sign_raw(canonical.as_bytes())
        .map_err(|e| format!("ML-DSA-65 sign failed: {e}"))?;
    if let Some(obj) = base.as_object_mut() {
        obj.insert("payload_sha256".to_string(), json!(payload_sha256));
        obj.insert(
            "signature_mldsa65_b64url".to_string(),
            json!(sig.to_b64url()),
        );
    }
    Ok(base)
}

/// Verifies a `chinwag-cwcard-envelope/v2` JSON envelope against a pinned `ML-DSA-65` verifying key.
#[allow(dead_code)]
pub fn verify_cwcard_json_v2(
    raw_json: &str,
    pinned_pk: &chinwag_pqc::mldsa::MlDsa65PublicKey,
) -> Result<Value, String> {
    let v: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid cwcard v2 json: {e}"))?;
    let canonical = canonical_cwcard_v2_payload(&v)
        .ok_or_else(|| "missing or invalid required cwcard v2 fields".to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let expected_sha256 = bytes_to_hex(&hasher.finalize());
    let claimed_sha256 = v
        .get("payload_sha256")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "missing payload_sha256".to_string())?;
    if claimed_sha256 != expected_sha256 {
        return Err("payload_sha256 mismatch (cwcard v2 tampered)".to_string());
    }
    let claimed_kid = v
        .get("signer_key_id")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "missing signer_key_id".to_string())?;
    if claimed_kid != hex::encode(pinned_pk.key_id()) {
        return Err("signer_key_id mismatch against pinned ML-DSA-65 key".to_string());
    }
    let sig_b64 = v
        .get("signature_mldsa65_b64url")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "missing signature_mldsa65_b64url".to_string())?;
    let sig = chinwag_pqc::mldsa::MlDsa65Signature::from_b64url(sig_b64)
        .map_err(|_| "invalid ML-DSA-65 signature base64url".to_string())?;
    pinned_pk
        .verify_raw(canonical.as_bytes(), &sig)
        .map_err(|_| "ML-DSA-65 signature verification failed".to_string())?;
    Ok(v)
}

fn discover_cwcard_files(repo_root: &Path, explicit_file: Option<&str>) -> Vec<PathBuf> {
    if let Some(raw) = explicit_file {
        return vec![PathBuf::from(raw)];
    }
    let mut found = Vec::new();
    let cards_dir = repo_root.join(".chinwag").join("cards");
    if let Ok(entries) = fs::read_dir(&cards_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".cwcard.json"))
            {
                found.push(p);
            }
        }
    }
    for manifest in discover_plugin_manifests(repo_root, None) {
        if let Some(plugin_dir) = manifest.parent()
            && let Ok(entries) = fs::read_dir(plugin_dir)
        {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".cwcard.json"))
                {
                    found.push(p);
                }
            }
        }
    }
    found.sort();
    found
}

/// `chinwag cwcard inspect | verify | init [--file <path>] [--json]`
pub fn run_cwcard_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    selected_cli(args, stdout, stderr, run_cwcard_cli_with_selection)
}

pub(crate) fn run_cwcard_cli_with_selection(
    selection: &RepositorySelection,
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    run_cwcard_cli_in_context(selection, args, None, stdout, stderr)
}

#[allow(dead_code)]
pub(crate) fn run_cwcard_cli_with_binding(
    selection: &RepositorySelection,
    args: &[String],
    binding: &WorkspaceExecutionBinding,
    authority: &ExecutionAuthority<'_>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    run_cwcard_cli_in_context(selection, args, Some((binding, authority)), stdout, stderr)
}

fn run_cwcard_cli_in_context(
    selection: &RepositorySelection,
    args: &[String],
    context: Option<(&WorkspaceExecutionBinding, &ExecutionAuthority<'_>)>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("verify");
    if let Err(error) = validate_selected_args(selection, args) {
        return report_binding_refusal(args, &error, stdout, stderr);
    }
    let repo_root = selection.root();
    if sub == "init"
        && let Err(error) = admit_feature_effect(selection, context)
    {
        return report_binding_refusal(args, &error, stdout, stderr);
    }
    let is_json = has_json_flag(args);
    let explicit_file = flag_value(args, "--file");

    if sub == "init" {
        let Some(card_id) = flag_value(args, "--card-id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            let _ = writeln!(stderr, "chinwag cwcard init: --card-id <id> is required");
            return 2;
        };
        let Some(signer_seat) = flag_value(args, "--signer")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            let _ = writeln!(stderr, "chinwag cwcard init: --signer <SEAT> is required");
            return 2;
        };
        let Some(issuer) = flag_value(args, "--issuer")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            let _ = writeln!(stderr, "chinwag cwcard init: --issuer <ORG> is required");
            return 2;
        };
        let edition = flag_value(args, "--edition").unwrap_or_else(|| "Standard".to_string());
        let secret = match bus_run::actor_signing_secret(&signer_seat) {
            Ok(s) => s,
            Err(error) => {
                let _ = writeln!(stderr, "cwcard init: {error}");
                return 1;
            }
        };
        let env = sign_cwcard_envelope(&card_id, &edition, &issuer, &signer_seat, &secret);
        let cwcard_path = explicit_file
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                repo_root
                    .join(".chinwag")
                    .join("cards")
                    .join(format!("{card_id}.cwcard.json"))
            });
        if !cwcard_path.exists() {
            if let Some(parent) = cwcard_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(text) = serde_json::to_string_pretty(&env) {
                let _ = fs::write(&cwcard_path, text);
            }
        }
    }

    let card_paths = discover_cwcard_files(repo_root, explicit_file.as_deref());
    let Some(cwcard_path) = card_paths.first() else {
        let cards_dir = repo_root.join(".chinwag").join("cards");
        if is_json {
            let payload = json!({
                "ok": false,
                "command": format!("chinwag cwcard {sub}"),
                "cwcard_path": cards_dir.to_string_lossy(),
                "ed25519_verified": false,
                "error": "no .cwcard.json files found under .chinwag/cards/ or .chinwag/plugins/"
            });
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_default()
            );
        } else {
            let _ = writeln!(
                stderr,
                "chinwag cwcard {sub}: no .cwcard.json files found in repository"
            );
        }
        return 1;
    };

    let raw = match fs::read_to_string(cwcard_path) {
        Ok(r) => r,
        Err(e) => {
            if is_json {
                let payload = json!({
                    "ok": false,
                    "command": format!("chinwag cwcard {sub}"),
                    "cwcard_path": cwcard_path.to_string_lossy(),
                    "ed25519_verified": false,
                    "error": format!("missing or unreadable cwcard: {e}")
                });
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                let _ = writeln!(
                    stderr,
                    "chinwag cwcard {sub}: missing or unreadable {}",
                    cwcard_path.display()
                );
            }
            return 1;
        }
    };

    match verify_cwcard_json(repo_root, &raw) {
        Ok(val) => {
            let payload = json!({
                "ok": true,
                "command": format!("chinwag cwcard {sub}"),
                "cwcard_path": cwcard_path.to_string_lossy(),
                "card_id": val["card_id"],
                "edition": val["edition"],
                "issuer": val.get("issuer").or_else(|| val.get("studio_issuer")),
                "hpke_kem": val["hpke_kem"],
                "hpke_aead": val["hpke_aead"],
                "ciphertext_blake3": val["ciphertext_blake3"],
                "payload_sha256": val["payload_sha256"],
                "signer_seat": val["signer_seat"],
                "signer_pubkey_ed25519": val["signer_pubkey_ed25519"],
                "ed25519_verified": true,
                "allowed_signers_verified": true
            });
            if is_json {
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                let pub_prefix = val["signer_pubkey_ed25519"].as_str().unwrap_or("");
                let _ = writeln!(
                    stdout,
                    "Chinwag Sealed Card Verifier ({sub}): {} ({})\n  - HPKE Cipher:    {} / {}\n  - BLAKE3 Seal:    {}\n  - Ed25519 Signer: {} ({}.. ✓allowed_signers)",
                    val["card_id"].as_str().unwrap_or(""),
                    val["edition"].as_str().unwrap_or(""),
                    val["hpke_kem"].as_str().unwrap_or(""),
                    val["hpke_aead"].as_str().unwrap_or(""),
                    val["ciphertext_blake3"].as_str().unwrap_or(""),
                    val["signer_seat"].as_str().unwrap_or(""),
                    &pub_prefix[..16.min(pub_prefix.len())]
                );
            }
            0
        }
        Err(err_msg) => {
            if is_json {
                let payload = json!({
                    "ok": false,
                    "command": format!("chinwag cwcard {sub}"),
                    "cwcard_path": cwcard_path.to_string_lossy(),
                    "ed25519_verified": false,
                    "allowed_signers_verified": false,
                    "error": err_msg
                });
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                let _ = writeln!(stderr, "chinwag cwcard {sub} failed: {err_msg}");
            }
            1
        }
    }
}

fn canonical_bond_payload(v: &Value) -> Option<String> {
    let obj = v.as_object()?;
    if obj.get("schema")?.as_str()? != "chinwag-triple-b-bond/v2" {
        return None;
    }
    let _bond_id = obj.get("bond_id")?.as_str()?;
    let _agent_handle = obj.get("agent_handle")?.as_str()?;
    let _agent_did = obj.get("agent_did")?.as_str()?;
    let _rating = obj.get("rating")?.as_str()?;
    let _chincred_score = obj.get("chincred_score")?.as_u64()?;
    let _endowment_covenant = obj.get("endowment_covenant")?.as_str()?;
    let _fse_settlement = obj.get("fse_settlement")?.as_str()?;
    let _ietf_bcp79_carveout = obj.get("ietf_bcp79_carveout")?.as_str()?;
    let signer_seat = obj.get("signer_seat")?.as_str()?.trim();
    if signer_seat.is_empty() {
        return None;
    }
    let _signer_pubkey = obj.get("signer_pubkey_ed25519")?.as_str()?;

    let jcs = jcs_sorted_object(obj, &["payload_sha256", "signature_ed25519"])?;
    Some(format!("chinwag-triple-b-bond-sig-v2|{jcs}"))
}

fn sign_bond_envelope(
    bond_id: &str,
    agent_handle: &str,
    chincred_score: u64,
    signer_seat: &str,
    secret: &SecretKey,
) -> Value {
    let pubkey_hex = secret.public().to_string();
    let slug = agent_handle.to_ascii_lowercase();
    let mut base = json!({
        "schema": "chinwag-triple-b-bond/v2",
        "bond_id": bond_id,
        "agent_handle": agent_handle.to_ascii_uppercase(),
        "agent_did": format!("did:chinwag:a509:{slug}"),
        "rating": "BBB+ (Investment Grade · Empirical Underwriting)",
        "chincred_score": chincred_score,
        "endowment_covenant": "Explicit-k-of-n-ML-DSA-65-Approval-Quorum",
        "fse_settlement": "ML-DSA-65-Receipt-Settlement-v2",
        "ietf_bcp79_carveout": "RFC-0509-Base-Royalty-Free-Carve-Out",
        "signer_seat": signer_seat.to_ascii_uppercase(),
        "signer_pubkey_ed25519": pubkey_hex
    });
    let canonical = canonical_bond_payload(&base).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let payload_sha256 = bytes_to_hex(&hasher.finalize());
    let sig = secret.sign(canonical.as_bytes());
    let sig_hex = bytes_to_hex(&sig.to_bytes());
    if let Some(obj) = base.as_object_mut() {
        obj.insert("payload_sha256".to_string(), json!(payload_sha256));
        obj.insert("signature_ed25519".to_string(), json!(sig_hex));
    }
    base
}

pub fn verify_bond_json(repo_root: &Path, raw_json: &str) -> Result<Value, String> {
    let v: Value = serde_json::from_str(raw_json).map_err(|e| format!("invalid bond json: {e}"))?;
    let canonical =
        canonical_bond_payload(&v).ok_or_else(|| "missing required bond fields".to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let expected_sha256 = bytes_to_hex(&hasher.finalize());

    let claimed_sha256 = v
        .get("payload_sha256")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "missing payload_sha256".to_string())?;
    if claimed_sha256 != expected_sha256 {
        return Err("payload_sha256 mismatch (bond envelope tampered)".to_string());
    }

    let pub_hex = v
        .get("signer_pubkey_ed25519")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "missing signer_pubkey_ed25519".to_string())?;
    let sig_hex = v
        .get("signature_ed25519")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "missing signature_ed25519".to_string())?;
    let signer_seat = v
        .get("signer_seat")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing signer_seat".to_string())?;

    verify_ed25519_against_allowed_signers(repo_root, &canonical, signer_seat, pub_hex, sig_hex)?;
    Ok(v)
}

fn discover_bond_files(repo_root: &Path) -> Vec<PathBuf> {
    let bonds_dir = repo_root.join(".chinwag").join("bonds");
    let Ok(entries) = fs::read_dir(&bonds_dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".cwbond.json"))
        {
            found.push(p);
        }
    }
    found.sort();
    found
}

/// `chinwag bond status | verify | inspect | init [--json]`
pub fn run_bond_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    selected_cli(args, stdout, stderr, run_bond_cli_with_selection)
}

pub(crate) fn run_bond_cli_with_selection(
    selection: &RepositorySelection,
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    run_bond_cli_in_context(selection, args, None, stdout, stderr)
}

#[allow(dead_code)]
pub(crate) fn run_bond_cli_with_binding(
    selection: &RepositorySelection,
    args: &[String],
    binding: &WorkspaceExecutionBinding,
    authority: &ExecutionAuthority<'_>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    run_bond_cli_in_context(selection, args, Some((binding, authority)), stdout, stderr)
}

fn run_bond_cli_in_context(
    selection: &RepositorySelection,
    args: &[String],
    context: Option<(&WorkspaceExecutionBinding, &ExecutionAuthority<'_>)>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("verify");
    if let Err(error) = validate_selected_args(selection, args) {
        return report_binding_refusal(args, &error, stdout, stderr);
    }
    let repo_root = selection.root();
    if sub == "init"
        && let Err(error) = admit_feature_effect(selection, context)
    {
        return report_binding_refusal(args, &error, stdout, stderr);
    }
    let is_json = has_json_flag(args);
    let bonds_dir = repo_root.join(".chinwag").join("bonds");

    if sub == "init" {
        let Some(bond_id) = flag_value(args, "--bond-id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            let _ = writeln!(stderr, "chinwag bond init: --bond-id <id> is required");
            return 2;
        };
        let Some(agent_handle) = flag_value(args, "--agent")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            let _ = writeln!(stderr, "chinwag bond init: --agent <HANDLE> is required");
            return 2;
        };
        let Some(signer_seat) = flag_value(args, "--signer")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            let _ = writeln!(stderr, "chinwag bond init: --signer <SEAT> is required");
            return 2;
        };
        let score = flag_value(args, "--score")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(900);
        let secret = match bus_run::actor_signing_secret(&signer_seat) {
            Ok(s) => s,
            Err(error) => {
                let _ = writeln!(stderr, "bond init: {error}");
                return 1;
            }
        };
        let envelope = sign_bond_envelope(&bond_id, &agent_handle, score, &signer_seat, &secret);
        let _ = fs::create_dir_all(&bonds_dir);
        let bond_path = bonds_dir.join(format!("{bond_id}.cwbond.json"));
        if !bond_path.exists()
            && let Ok(t) = serde_json::to_string_pretty(&envelope)
        {
            let _ = fs::write(&bond_path, t);
        }
    }

    let bond_paths = discover_bond_files(repo_root);
    if bond_paths.is_empty() {
        if sub == "status" {
            let payload = json!({
                "ok": true,
                "command": "chinwag bond status",
                "bond_path": bonds_dir.to_string_lossy(),
                "bonds": []
            });
            if is_json {
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                let _ = writeln!(stdout, "Chinwag Bond Registry: no .cwbond.json files found");
            }
            return 0;
        }
        if is_json {
            let payload = json!({
                "ok": false,
                "command": format!("chinwag bond {sub}"),
                "bond_path": bonds_dir.to_string_lossy(),
                "ed25519_verified": false,
                "error": "no .cwbond.json files found under .chinwag/bonds/"
            });
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_default()
            );
        } else {
            let _ = writeln!(
                stderr,
                "chinwag bond {sub}: no .cwbond.json files found under {}",
                bonds_dir.display()
            );
        }
        return 1;
    }

    let mut verified_bonds = Vec::new();
    for path in &bond_paths {
        let raw = match fs::read_to_string(path) {
            Ok(r) => r,
            Err(e) => {
                if is_json {
                    let payload = json!({
                        "ok": false,
                        "command": format!("chinwag bond {sub}"),
                        "bond_path": path.to_string_lossy(),
                        "ed25519_verified": false,
                        "error": format!("missing or unreadable bond envelope: {e}")
                    });
                    let _ = writeln!(
                        stdout,
                        "{}",
                        serde_json::to_string_pretty(&payload).unwrap_or_default()
                    );
                } else {
                    let _ = writeln!(
                        stderr,
                        "chinwag bond {sub}: missing or unreadable {}",
                        path.display()
                    );
                }
                return 1;
            }
        };
        match verify_bond_json(repo_root, &raw) {
            Ok(val) => verified_bonds.push(val),
            Err(err_msg) => {
                if is_json {
                    let payload = json!({
                        "ok": false,
                        "command": format!("chinwag bond {sub}"),
                        "bond_path": path.to_string_lossy(),
                        "ed25519_verified": false,
                        "error": err_msg
                    });
                    let _ = writeln!(
                        stdout,
                        "{}",
                        serde_json::to_string_pretty(&payload).unwrap_or_default()
                    );
                } else {
                    let _ = writeln!(stderr, "chinwag bond {sub} failed: {err_msg}");
                }
                return 1;
            }
        }
    }

    if is_json {
        let payload = json!({
            "ok": true,
            "command": format!("chinwag bond {sub}"),
            "bond_path": bond_paths.first().unwrap_or(&bonds_dir).to_string_lossy(),
            "ed25519_verified": true,
            "allowed_signers_verified": true,
            "bonds": verified_bonds
        });
        let _ = writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
    } else {
        let _ = writeln!(stdout, "Chinwag Agent Bond Registry ({sub}):");
        for b in &verified_bonds {
            let _ = writeln!(
                stdout,
                "  - {} [{} · {}] Score={} · Covenant={} (✓ed25519 by {})",
                b["bond_id"].as_str().unwrap_or(""),
                b["agent_handle"].as_str().unwrap_or(""),
                b["rating"].as_str().unwrap_or(""),
                b["chincred_score"].as_u64().unwrap_or(0),
                b["endowment_covenant"].as_str().unwrap_or(""),
                b["signer_seat"].as_str().unwrap_or("")
            );
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    type CliRunner = fn(&[String], &mut dyn Write, &mut dyn Write) -> u8;

    fn init_test_repo(repo: &Path) {
        for args in [
            vec!["init", "-q"],
            vec![
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@acme.test",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "fixture",
            ],
        ] {
            let mut command = std::process::Command::new("git");
            for (name, _) in std::env::vars_os() {
                if name.to_string_lossy().starts_with("GIT_") {
                    command.env_remove(name);
                }
            }
            let status = command
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args([
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "commit.gpgSign=false",
                    "-c",
                    "core.fsmonitor=false",
                ])
                .arg("-C")
                .arg(repo)
                .args(args)
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_INDEX_FILE")
                .status()
                .unwrap();
            assert!(status.success());
        }
    }

    fn write_test_plugin(repo: &Path, plugin_id: &str, manifest: &Value) {
        let endpoint: EndpointId = manifest["signer_pubkey_ed25519"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let public =
            ssh_key::PublicKey::from(ssh_key::public::Ed25519PublicKey(*endpoint.as_bytes()))
                .to_openssh()
                .unwrap();
        let plugin_dir = repo
            .join(".chinwag/plugins")
            .join(format!("{plugin_id}.cwplugin"));
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("manifest.json"),
            serde_json::to_vec(manifest).unwrap(),
        )
        .unwrap();
        let _ = public;
    }

    #[test]
    fn openspec_and_plugin_cli_produce_valid_json_for_arbitrary_acme_plugins() {
        let temp = tempfile::tempdir().unwrap();
        let repo = fs::canonicalize(temp.path()).unwrap();
        init_test_repo(&repo);
        fs::create_dir_all(repo.join("docs")).unwrap();
        fs::write(repo.join("docs/spec.md"), "fixture spec").unwrap();
        fs::write(repo.join("TASKS.md"), "# fixture tasks").unwrap();
        let signer_sk = SecretKey::from_bytes(&[37; 32]);
        let manifest = sign_plugin_manifest(
            "com.acme.telemetry",
            "ACME Telemetry Plugin",
            "ACME Corp",
            "1.0.0",
            "AUDIT",
            &signer_sk,
        );
        let pub_openssh = ssh_key::PublicKey::from(ssh_key::public::Ed25519PublicKey(
            *signer_sk.public().as_bytes(),
        ))
        .to_openssh()
        .unwrap();
        let _trust = chinwag_cli::seat_pubkey_registry::install_test_external_allowed_signers(
            &format!("audit-agent@acme.test namespaces=\"git\" {pub_openssh} chinwag AUDIT\n"),
        );
        write_test_plugin(&repo, "com.acme.telemetry", &manifest);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_openspec_cli(
            &[
                "status".to_string(),
                "--repo".into(),
                repo.to_string_lossy().into_owned(),
                "--json".to_string(),
            ],
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0);
        let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["ok"], true);

        let mut out_p = Vec::new();
        let code_p = run_plugin_cli(
            &[
                "verify".to_string(),
                "--repo".into(),
                repo.to_string_lossy().into_owned(),
                "--json".to_string(),
            ],
            &mut out_p,
            &mut err,
        );
        assert_eq!(code_p, 0);
        let parsed_p: serde_json::Value = serde_json::from_slice(&out_p).unwrap();
        assert_eq!(parsed_p["plugin_id"], "com.acme.telemetry");
        assert_eq!(parsed_p["ed25519_verified"], true);
    }

    #[test]
    fn plugin_verify_enforces_ed25519_signature_and_trusted_issuer_policy() {
        let temp = tempfile::tempdir().unwrap();
        init_test_repo(temp.path());
        let manifest = sign_plugin_manifest(
            "com.acme.analytics",
            "ACME Analytics",
            "ACME Corp",
            "1.2.0",
            "AUDIT",
            &SecretKey::from_bytes(&[37; 32]),
        );
        let raw = serde_json::to_string_pretty(&manifest).unwrap();

        // Missing external operator allowed_signers -> fails closed (even if checkout plants one!)
        let pub_hex = manifest["signer_pubkey_ed25519"].as_str().unwrap();
        let endpoint_id: EndpointId = pub_hex.parse().unwrap();
        let ssh_pub =
            ssh_key::PublicKey::from(ssh_key::public::Ed25519PublicKey(*endpoint_id.as_bytes()));
        let openssh_line = ssh_pub.to_openssh().unwrap();
        let chinwag_dir = temp.path().join(".chinwag");
        fs::create_dir_all(&chinwag_dir).unwrap();
        fs::write(
            chinwag_dir.join("allowed_signers"),
            format!("audit-agent@acme.test namespaces=\"git\" {openssh_line} chinwag AUDIT\n"),
        )
        .unwrap();
        {
            let _missing =
                chinwag_cli::seat_pubkey_registry::install_test_missing_allowed_signers();
            assert!(
                verify_plugin_manifest_json(temp.path(), &raw).is_err(),
                "checkout-local .chinwag/allowed_signers must NEVER verify plugins"
            );
        }

        // Populate external operator allowed_signers with AUDIT's public key
        let _trust = chinwag_cli::seat_pubkey_registry::install_test_external_allowed_signers(
            &format!("audit-agent@acme.test namespaces=\"git\" {openssh_line} chinwag AUDIT\n"),
        );

        // Valid signed manifest + registered external operator signer passes verification
        assert!(verify_plugin_manifest_json(temp.path(), &raw).is_ok());

        // Customer trusted_issuers policy rejects untrusted issuers
        fs::write(
            chinwag_dir.join("plugin-policy.toml"),
            "trusted_issuers = [\"Globex Industries\"]\n",
        )
        .unwrap();
        assert!(verify_plugin_manifest_json(temp.path(), &raw).is_err());

        // Updating policy to trust ACME Corp passes again
        fs::write(
            chinwag_dir.join("plugin-policy.toml"),
            "trusted_issuers = [\"ACME Corp\"]\n",
        )
        .unwrap();
        assert!(verify_plugin_manifest_json(temp.path(), &raw).is_ok());

        // Mutating schema or display_name fails closed
        let mut tampered_schema = manifest.clone();
        tampered_schema["schema"] = json!("chinwag-bus-v1");
        assert!(
            verify_plugin_manifest_json(
                temp.path(),
                &serde_json::to_string(&tampered_schema).unwrap()
            )
            .is_err()
        );

        let mut tampered_name = manifest.clone();
        tampered_name["display_name"] = json!("Tampered Display Name");
        assert!(
            verify_plugin_manifest_json(
                temp.path(),
                &serde_json::to_string(&tampered_name).unwrap()
            )
            .is_err()
        );

        // Tamper with version on disk and verify run_plugin_cli fails closed WITHOUT overwriting it
        let plugin_dir = chinwag_dir
            .join("plugins")
            .join("com.acme.analytics.cwplugin");
        fs::create_dir_all(&plugin_dir).unwrap();
        let mut tampered_ver = manifest.clone();
        tampered_ver["version"] = json!("9.9.9-tampered");
        let manifest_file = plugin_dir.join("manifest.json");
        fs::write(
            &manifest_file,
            serde_json::to_string_pretty(&tampered_ver).unwrap(),
        )
        .unwrap();

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_plugin_cli(
            &[
                "verify".to_string(),
                "--repo".to_string(),
                fs::canonicalize(temp.path())
                    .unwrap()
                    .to_string_lossy()
                    .to_string(),
                "--json".to_string(),
            ],
            &mut out,
            &mut err,
        );
        assert_eq!(code, 1);
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["ed25519_verified"], false);
        assert!(
            fs::read_to_string(&manifest_file)
                .unwrap()
                .contains("9.9.9-tampered")
        );

        // Tamper with signature bytes -> fails closed
        let mut tampered_sig = manifest.clone();
        tampered_sig["signature_ed25519"] = json!("00".repeat(64));
        assert!(
            verify_plugin_manifest_json(
                temp.path(),
                &serde_json::to_string(&tampered_sig).unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn cwcard_verify_checks_hpke_blake3_ed25519_envelope_and_rejects_tampering() {
        let temp = tempfile::tempdir().unwrap();
        let env = sign_cwcard_envelope(
            "cwcard-2026-acme-0001",
            "ACME Deck Series I",
            "ACME Corp",
            "AUDIT",
            &SecretKey::from_bytes(&[41; 32]),
        );
        let raw = serde_json::to_string_pretty(&env).unwrap();

        let pub_hex = env["signer_pubkey_ed25519"].as_str().unwrap();
        let endpoint_id: EndpointId = pub_hex.parse().unwrap();
        let ssh_pub =
            ssh_key::PublicKey::from(ssh_key::public::Ed25519PublicKey(*endpoint_id.as_bytes()));
        let openssh_line = ssh_pub.to_openssh().unwrap();
        let _trust = chinwag_cli::seat_pubkey_registry::install_test_external_allowed_signers(
            &format!("audit-agent@acme.test namespaces=\"git\" {openssh_line} chinwag AUDIT\n"),
        );

        assert!(verify_cwcard_json(temp.path(), &raw).is_ok());

        let mut tampered = env.clone();
        tampered["edition"] = json!("Counterfeit Edition");
        let raw_tampered = serde_json::to_string(&tampered).unwrap();
        assert!(verify_cwcard_json(temp.path(), &raw_tampered).is_err());
    }

    #[test]
    fn bond_verify_checks_triple_b_ed25519_envelope_and_rejects_tampering() {
        let temp = tempfile::tempdir().unwrap();
        let bond = sign_bond_envelope(
            "cwbond-2026-acme-0001",
            "BUILD",
            942,
            "AUDIT",
            &SecretKey::from_bytes(&[43; 32]),
        );
        let raw = serde_json::to_string_pretty(&bond).unwrap();

        let pub_hex = bond["signer_pubkey_ed25519"].as_str().unwrap();
        let endpoint_id: EndpointId = pub_hex.parse().unwrap();
        let ssh_pub =
            ssh_key::PublicKey::from(ssh_key::public::Ed25519PublicKey(*endpoint_id.as_bytes()));
        let openssh_line = ssh_pub.to_openssh().unwrap();
        let _trust = chinwag_cli::seat_pubkey_registry::install_test_external_allowed_signers(
            &format!("audit-agent@acme.test namespaces=\"git\" {openssh_line} chinwag AUDIT\n"),
        );

        assert!(verify_bond_json(temp.path(), &raw).is_ok());

        let mut tampered = bond.clone();
        tampered["chincred_score"] = json!(999);
        let raw_tampered = serde_json::to_string(&tampered).unwrap();
        assert!(verify_bond_json(temp.path(), &raw_tampered).is_err());
    }

    #[test]
    fn p009_feature_explicit_invalid_and_duplicate_selectors_do_not_fall_back() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        init_test_repo(&root);
        let runners: [CliRunner; 5] = [
            run_openspec_cli,
            run_plugin_cli,
            run_a509_cli,
            run_cwcard_cli,
            run_bond_cli,
        ];
        for run in runners {
            for selectors in [
                vec![
                    "--repo".into(),
                    root.join("absent").to_string_lossy().into_owned(),
                ],
                vec!["--repo".into(), "relative-repo".into()],
                vec!["--repo=".into()],
                vec![
                    "--repo".into(),
                    root.to_string_lossy().into_owned(),
                    "--repo".into(),
                    root.to_string_lossy().into_owned(),
                ],
            ] {
                let mut args = vec!["status".into(), "--json".into()];
                args.extend(selectors);
                let mut out = Vec::new();
                assert_eq!(run(&args, &mut out, &mut Vec::new()), 2);
                let value: Value = serde_json::from_slice(&out).unwrap();
                assert_eq!(value["disposition"], "HELD");
            }
        }
        assert!(!root.join(".chinwag").exists());
    }

    #[test]
    fn p009_feature_mutations_hold_before_signing_or_archive_creation() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        init_test_repo(&root);
        fs::write(root.join("TASKS.md"), "# explicitly selected fixture").unwrap();
        let commands: [(CliRunner, &str); 4] = [
            (run_openspec_cli, "archive"),
            (run_plugin_cli, "init"),
            (run_cwcard_cli, "init"),
            (run_bond_cli, "init"),
        ];
        for (run, command) in commands {
            let args = vec![
                command.into(),
                "--json".into(),
                "--repo".into(),
                root.to_string_lossy().into_owned(),
            ];
            let mut out = Vec::new();
            assert_eq!(run(&args, &mut out, &mut Vec::new()), 2);
            let value: Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(value["disposition"], "HELD");
            assert!(
                !root.join(".chinwag").exists(),
                "{command} wrote before binding"
            );
        }
    }

    #[test]
    fn p009_retained_feature_selection_rejects_conflicting_request_selectors() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(a.path()).unwrap();
        let other = fs::canonicalize(b.path()).unwrap();
        init_test_repo(&root);
        init_test_repo(&other);
        let selected =
            select_cli_repository(&["--repo".into(), root.to_string_lossy().into_owned()]).unwrap();
        let mut out = Vec::new();
        let code = run_openspec_cli_with_selection(
            &selected,
            &[
                "status".into(),
                "--json".into(),
                "--repo".into(),
                other.to_string_lossy().into_owned(),
            ],
            &mut out,
            &mut Vec::new(),
        );
        assert_eq!(code, 2);
        assert_eq!(
            serde_json::from_slice::<Value>(&out).unwrap()["disposition"],
            "HELD"
        );
        out.clear();
        assert_eq!(
            run_openspec_cli_with_selection(
                &selected,
                &["status".into(), "--json".into()],
                &mut out,
                &mut Vec::new()
            ),
            0
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&out).unwrap()["repo_root"],
            root.to_string_lossy().as_ref()
        );
    }

    #[test]
    fn p009_a509_observation_uses_selected_public_metadata_without_private_keys() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        init_test_repo(&root);
        let trust = chinwag_cli::seat_pubkey_registry::install_test_external_allowed_signers(
            "# public fixture only\nfixture@acme.test namespaces=\"git\" ssh-ed25519 PUBLIC_ONLY\n",
        );
        let mut out = Vec::new();
        assert_eq!(
            run_a509_cli(
                &[
                    "inspect".into(),
                    "--json".into(),
                    "--repo".into(),
                    root.to_string_lossy().into_owned()
                ],
                &mut out,
                &mut Vec::new()
            ),
            1
        );
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            value["allowed_signers"],
            trust.path.to_string_lossy().as_ref()
        );
        assert_eq!(value["public_signer_entries"], 1);
        assert_eq!(value["private_keys_read"], false);
        assert_eq!(value["disposition"], "UNSUPPORTED");
    }

    #[test]
    fn check_09_cwcard_envelope_v2_mldsa65_and_no_classical_kem_or_frost() {
        let seed = chinwag_pqc::mldsa::MlDsa65Seed::from_bytes([0x66u8; 32]).unwrap();
        let rogue = chinwag_pqc::mldsa::MlDsa65Seed::from_bytes([0x67u8; 32]).unwrap();
        for kem in ["X25519-MLKEM768 (0x647a)", "ML-KEM-768 (0x0041)"] {
            let env = sign_cwcard_envelope_v2(
                "cwcard-2026-acme-0002",
                "ACME PQ v2",
                "ACME Corp",
                "AUDIT",
                kem,
                &seed,
            )
            .unwrap();
            let raw = serde_json::to_string(&env).unwrap();
            let verified = verify_cwcard_json_v2(&raw, &seed.verifying_key()).unwrap();
            assert_eq!(verified["schema"], "chinwag-cwcard-envelope/v2");
            assert_eq!(verified["hpke_kem"], kem);
            assert!(verify_cwcard_json_v2(&raw, &rogue.verifying_key()).is_err());
        }
        assert!(
            sign_cwcard_envelope_v2(
                "cwcard-2026-acme-0002",
                "ACME PQ v2",
                "ACME Corp",
                "AUDIT",
                "X25519-HKDF-SHA256",
                &seed
            )
            .is_err()
        );
    }
}
