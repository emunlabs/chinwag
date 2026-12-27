// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const UNCONFIGURED_IDENTITY: &str = "unconfigured";

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RelayRouteConfig {
    pub seat: String,
    #[serde(default)]
    pub channel: String,
    #[serde(default)]
    pub listener_prefix: Option<String>,
    #[serde(default)]
    pub webhook_env: Option<String>,
    #[serde(default)]
    pub webhook_file: Option<String>,
    #[serde(default)]
    pub direct_reports: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RelayConfigFile {
    #[serde(default)]
    pub routes: Vec<RelayRouteConfig>,
}

// Invoked from main.rs (`chinwag onboard`); compiled into lib test harness via lib.rs.
#[cfg_attr(test, allow(dead_code))]
#[derive(Debug, Clone, Default)]
pub struct EnrolledFleetSummary {
    pub enrolled_peers: usize,
    pub enrolled_seats: usize,
    pub cleanroom_vm_slots: usize,
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct IdentityConfig {
    pub configured: bool,
    pub actor_id: String,
    pub handle: String,
    pub display_name: String,
    pub machine_name: String,
    pub mission_control_url: String,
    pub fallback_hub_url: String,
    pub api_key: String,
}

fn detect_local_hostname() -> String {
    if let Ok(h) = env::var("CHINWAG_HOSTNAME").or_else(|_| env::var("HOSTNAME")) {
        let trimmed = h.trim().to_string();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    if let Ok(out) = Command::new("/bin/hostname").output() {
        let h = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !h.is_empty() {
            return h;
        }
    }
    "localhost".to_string()
}

fn configured_fallback_hub_urls() -> Vec<String> {
    env::var("CHINWAG_FALLBACK_HUB_URLS")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Inspect operator-owned external roster/peer configuration to report dynamic
/// fleet counts for `chinwag onboard`. Clean homes with no enrollment return 0.
#[cfg_attr(test, allow(dead_code))]
pub fn detect_enrolled_fleet_summary() -> EnrolledFleetSummary {
    let home = env::var("HOME").unwrap_or_default();
    let roster_path = env::var("CHINWAG_OFFLINE_ROSTER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            (!home.trim().is_empty())
                .then(|| PathBuf::from(&home).join(".chinwag/offline-roster.json"))
        });

    let mut seats = BTreeSet::new();
    let mut peers = BTreeSet::new();

    if let Some(path) = roster_path
        && let Ok(raw) = fs::read_to_string(path)
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        if let Some(entries) = parsed
            .get("entries")
            .or_else(|| parsed.get("seats"))
            .and_then(|v| v.as_array())
        {
            for entry in entries {
                if let Some(seat) = entry
                    .get("seat")
                    .or_else(|| entry.get("name"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    seats.insert(seat.to_ascii_uppercase());
                }
                if let Some(host) = entry
                    .get("host")
                    .or_else(|| entry.get("host_id"))
                    .or_else(|| entry.get("peer_id"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    peers.insert(host.to_string());
                }
            }
        }
        if let Some(host_list) = parsed.get("hosts").and_then(|v| v.as_array()) {
            for host in host_list {
                if let Some(id) = host
                    .as_str()
                    .or_else(|| host.get("host_id").and_then(|v| v.as_str()))
                    .or_else(|| host.get("id").and_then(|v| v.as_str()))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    peers.insert(id.to_string());
                }
            }
        }
    }

    if !home.trim().is_empty() {
        let peers_toml = PathBuf::from(&home).join(".chinwag/peers.toml");
        if let Ok(raw) = fs::read_to_string(peers_toml)
            && let Ok(parsed) = toml::from_str::<toml::Value>(&raw)
            && let Some(arr) = parsed.get("peers").and_then(|v| v.as_array())
        {
            for peer in arr {
                if let Some(id) = peer
                    .get("id")
                    .or_else(|| peer.get("host_id"))
                    .or_else(|| peer.get("name"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    peers.insert(id.to_string());
                }
            }
        }
    }

    let vm_slots_per_peer = env::var("CHINWAG_CLEANROOM_SLOTS_PER_PEER")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(2);
    let enrolled_peers = peers.len();
    let enrolled_seats = seats.len();
    let cleanroom_vm_slots = env::var("CHINWAG_CLEANROOM_VM_SLOTS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or_else(|| enrolled_peers.saturating_mul(vm_slots_per_peer));

    EnrolledFleetSummary {
        enrolled_peers,
        enrolled_seats,
        cleanroom_vm_slots,
    }
}

pub fn resolve_identity_config() -> IdentityConfig {
    let home = env::var("HOME").unwrap_or_default();
    let local_host = detect_local_hostname();
    let identity_path = env::var("CHINWAG_IDENTITY_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            (!home.trim().is_empty()).then(|| PathBuf::from(&home).join(".chinwag/identity.toml"))
        });

    resolve_identity_config_from(
        &home,
        &local_host,
        identity_path.as_deref(),
        env::var("CHINWAG_ACTOR_ID").ok().as_deref(),
        env::var("CHINWAG_ACTOR").ok().as_deref(),
        env::var("CHINWAG_DISPLAY_NAME").ok().as_deref(),
        env::var("CHINWAG_MISSION_CONTROL_URL").ok().as_deref(),
        env::var("CHINWAG_HUB_URL").ok().as_deref(),
        env::var("CHINWAG_FALLBACK_HUB_URL").ok().as_deref(),
        env::var("CHINWAG_API_KEY").ok().as_deref(),
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_identity_config_from(
    home: &str,
    local_host: &str,
    identity_path: Option<&Path>,
    env_actor_id: Option<&str>,
    env_actor: Option<&str>,
    env_display_name: Option<&str>,
    env_mission_control_url: Option<&str>,
    env_hub_url: Option<&str>,
    env_fallback_hub_url: Option<&str>,
    env_api_key: Option<&str>,
) -> IdentityConfig {
    let mut actor_id = String::new();
    let mut handle = String::new();
    let mut display_name = String::new();
    let mut machine_name = String::new();
    let mut mission_control_url = String::new();
    let mut fallback_hub_url = String::new();

    if let Some(path) = identity_path
        && let Ok(content) = fs::read_to_string(path)
    {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                let val = v
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .trim()
                    .to_string();
                match key {
                    "actor_id" => actor_id = val,
                    "handle" => handle = val,
                    "display_name" => display_name = val,
                    "machine_name" => machine_name = val,
                    "mission_control_url" | "hub_url" => mission_control_url = val,
                    "fallback_hub_url" => fallback_hub_url = val,
                    _ => {}
                }
            }
        }
    }

    if let Some(v) = env_actor_id.map(str::trim).filter(|s| !s.is_empty()) {
        actor_id = v.to_string();
    }
    if let Some(v) = env_actor.map(str::trim).filter(|s| !s.is_empty()) {
        handle = v.to_string();
    }
    if let Some(v) = env_display_name.map(str::trim).filter(|s| !s.is_empty()) {
        display_name = v.to_string();
    }
    if machine_name.is_empty() {
        machine_name = local_host.to_string();
    }

    // Never infer personal names or actor handles from hostnames or substrings.
    // An unconfigured host or partial identity reports explicit `unconfigured`
    // for any missing identity field until owner enrollment supplies it.
    let configured = !actor_id.is_empty() && !handle.is_empty();
    if actor_id.is_empty() {
        actor_id = UNCONFIGURED_IDENTITY.to_string();
    }
    if handle.is_empty() {
        handle = UNCONFIGURED_IDENTITY.to_string();
    }
    if display_name.is_empty() {
        display_name = if configured {
            handle.clone()
        } else {
            UNCONFIGURED_IDENTITY.to_string()
        };
    }

    if let Some(v) = env_mission_control_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        mission_control_url = v.to_string();
    }
    if mission_control_url.is_empty() {
        mission_control_url = env_hub_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("http://127.0.0.1:5487")
            .to_string();
    }
    mission_control_url = mission_control_url.trim_end_matches('/').to_string();

    if fallback_hub_url.is_empty() {
        fallback_hub_url = env_fallback_hub_url
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:5487".to_string());
    } else {
        fallback_hub_url = fallback_hub_url.trim_end_matches('/').to_string();
    }

    let mut api_key = env_api_key
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if api_key.is_empty() && !home.trim().is_empty() {
        let operator_key_path = PathBuf::from(home).join(".chinwag/api.key");
        if let Ok(k) = fs::read_to_string(operator_key_path) {
            api_key = k.trim().to_string();
        }
    }

    IdentityConfig {
        configured,
        actor_id,
        handle,
        display_name,
        machine_name,
        mission_control_url,
        fallback_hub_url,
        api_key,
    }
}

pub fn resolve_agent_relay_identity(seat: &str, base: &IdentityConfig) -> IdentityConfig {
    let home = env::var("HOME").unwrap_or_default();
    let clean_seat = seat
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim()
        .to_ascii_uppercase();
    let seat_slug = clean_seat
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>();

    let mut agent_key = env::var("CHINWAG_AGENT_API_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if agent_key.is_empty() && !home.trim().is_empty() {
        let local_agent_key = PathBuf::from(&home).join(".chinwag/agent-relay.key");
        if let Ok(k) = fs::read_to_string(local_agent_key) {
            agent_key = k.trim().to_string();
        }
    }
    if agent_key.is_empty() {
        agent_key = base.api_key.clone();
    }

    IdentityConfig {
        configured: !clean_seat.is_empty(),
        actor_id: format!("agent-{seat_slug}"),
        handle: format!("[{clean_seat}]"),
        display_name: format!("{clean_seat} Seat Relay"),
        machine_name: base.machine_name.clone(),
        mission_control_url: base.mission_control_url.clone(),
        fallback_hub_url: base.fallback_hub_url.clone(),
        api_key: agent_key,
    }
}

fn resolve_relay_config_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Ok(env_path) = env::var("CHINWAG_RELAY_CONFIG")
        && !env_path.trim().is_empty()
    {
        return Some(PathBuf::from(env_path.trim()));
    }
    if let Ok(cwd) = env::current_dir() {
        let candidate = cwd.join(".chinwag/relay.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        let candidate = PathBuf::from(home).join(".chinwag/relay.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn load_relay_config(explicit: Option<&Path>) -> Result<(PathBuf, RelayConfigFile), String> {
    let Some(path) = resolve_relay_config_path(explicit) else {
        return Err(
            "relay_unconfigured: create .chinwag/relay.toml (or pass --config <path>) with [[routes]]"
                .to_string(),
        );
    };
    let raw = fs::read_to_string(&path).map_err(|e| {
        format!(
            "relay_config_unreadable: could not read {}: {e}",
            path.display()
        )
    })?;
    let parsed: RelayConfigFile = toml::from_str(&raw).map_err(|e| {
        format!(
            "relay_config_invalid: failed to parse {}: {e}",
            path.display()
        )
    })?;
    if parsed.routes.is_empty() {
        return Err(format!(
            "relay_unconfigured: {} defines zero [[routes]] entries",
            path.display()
        ));
    }
    Ok((path, parsed))
}

fn resolve_route_webhook_url(route: &RelayRouteConfig) -> Option<String> {
    if let Some(env_name) = route.webhook_env.as_deref() {
        let trimmed_name = env_name.trim();
        if !trimmed_name.is_empty()
            && let Ok(val) = env::var(trimmed_name)
        {
            let clean = val.trim().to_string();
            if clean.starts_with("https://") {
                return Some(clean);
            }
        }
    }
    if let Some(file_spec) = route.webhook_file.as_deref() {
        let trimmed = file_spec.trim();
        if !trimmed.is_empty() {
            let expanded = if let Some(rest) = trimmed.strip_prefix("~/") {
                env::var("HOME")
                    .ok()
                    .map(|h| PathBuf::from(h).join(rest))
                    .unwrap_or_else(|| PathBuf::from(trimmed))
            } else {
                PathBuf::from(trimmed)
            };
            if let Ok(content) = fs::read_to_string(expanded) {
                for line in content.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let candidate = line
                        .strip_prefix("RELAY_WEBHOOK_URL=")
                        .or_else(|| line.strip_prefix("WEBHOOK_URL="))
                        .unwrap_or(line)
                        .trim()
                        .trim_matches('"')
                        .trim_matches('\'')
                        .trim();
                    if candidate.starts_with("https://") {
                        return Some(candidate.to_string());
                    }
                }
            }
        }
    }
    None
}

fn post_webhook(webhook_url: &str, text: &str) -> (bool, u16) {
    let payload = json!({ "text": text }).to_string();
    let output = Command::new("/usr/bin/curl")
        .args([
            "-sS",
            "-m",
            "10",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--data",
            &payload,
            webhook_url,
        ])
        .output();
    match output {
        Ok(out) => {
            let code_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let code = code_str.parse::<u16>().unwrap_or(0);
            ((200..300).contains(&code), code)
        }
        Err(_) => (false, 0),
    }
}

fn curl_post_json_endpoint(
    endpoint_url: &str,
    payload_str: &str,
    identity: &IdentityConfig,
    use_custom_resolve: bool,
) -> (bool, u16) {
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "-sS",
        "--connect-timeout",
        "2",
        "-m",
        "6",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
    ]);
    if use_custom_resolve
        && let Ok(resolve_spec) = env::var("CHINWAG_CURL_RESOLVE")
        && !resolve_spec.trim().is_empty()
    {
        cmd.args(["--resolve", resolve_spec.trim()]);
    }
    if !identity.api_key.is_empty() {
        cmd.args(["-H", &format!("Authorization: Bearer {}", identity.api_key)]);
    }
    if identity.actor_id.starts_with("agent-") {
        let seat_clean = identity.handle.trim_matches(|c| c == '[' || c == ']');
        cmd.args(["-H", &format!("X-Chinwag-Agent-Seat: {seat_clean}")]);
        cmd.args(["-H", &format!("X-Chinwag-Actor-Id: {}", identity.actor_id)]);
    } else if !identity.actor_id.is_empty() && identity.actor_id != UNCONFIGURED_IDENTITY {
        cmd.args(["-H", &format!("X-Chinwag-Actor: {}", identity.actor_id)]);
        cmd.args(["-H", &format!("X-Chinwag-Actor-Id: {}", identity.actor_id)]);
    }
    if !identity.machine_name.is_empty() {
        cmd.args([
            "-H",
            &format!("X-Chinwag-Machine: {}", identity.machine_name),
        ]);
    }
    cmd.args(["--data", payload_str, endpoint_url]);
    match cmd.output() {
        Ok(out) => {
            let code_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let code = code_str.parse::<u16>().unwrap_or(0);
            ((200..300).contains(&code), code)
        }
        Err(_) => (false, 0),
    }
}

fn post_mission_control_with_fallback(
    base_url: &str,
    path: &str,
    payload_str: &str,
    identity: &IdentityConfig,
) -> (bool, u16, String) {
    let trimmed_base = base_url.trim_end_matches('/');
    let primary_endpoint = format!("{trimmed_base}{path}");

    let (ok, code) = curl_post_json_endpoint(&primary_endpoint, payload_str, identity, false);
    if ok {
        return (true, code, primary_endpoint);
    }

    let mut fallbacks: Vec<(String, bool)> = Vec::new();
    let fb_base = identity.fallback_hub_url.trim_end_matches('/');
    if !fb_base.is_empty() {
        let fb_ep = format!("{fb_base}{path}");
        if fb_ep != primary_endpoint {
            fallbacks.push((fb_ep, false));
        }
    }
    for extra_base in configured_fallback_hub_urls()
        .into_iter()
        .chain(std::iter::once("http://127.0.0.1:5487".to_string()))
    {
        let ep = format!("{extra_base}{path}");
        let use_resolve = extra_base.starts_with("https://");
        if ep != primary_endpoint || use_resolve {
            fallbacks.push((ep, use_resolve));
        }
    }

    let mut last_code = code;
    for (fb_url, use_resolve) in fallbacks {
        let (fb_ok, fb_code) = curl_post_json_endpoint(&fb_url, payload_str, identity, use_resolve);
        if fb_ok {
            return (true, fb_code, fb_url);
        }
        if fb_code != 0 {
            last_code = fb_code;
        }
    }
    (false, last_code, primary_endpoint)
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    for i in 0..=(buf.len() - 4) {
        if &buf[i..i + 4] == b"\r\n\r\n" {
            return Some(i);
        }
    }
    None
}

/// Response headers as ordered `(name, value)` pairs.
type BeamHeaders = Vec<(String, String)>;
/// Status line, headers and body returned by one upstream exchange.
type BeamResponse = (String, BeamHeaders, Vec<u8>);

/// One inbound beam request to be replayed against the upstream hub.
struct BeamRequest<'a> {
    method: &'a str,
    path_and_query: &'a str,
    content_type: Option<&'a str>,
    accept: Option<&'a str>,
    actor_override: Option<&'a str>,
    body: &'a [u8],
}

fn beam_curl_exchange(
    hub_base: &str,
    request: &BeamRequest<'_>,
    identity: &IdentityConfig,
    use_custom_resolve: bool,
) -> Option<BeamResponse> {
    use std::process::Stdio;
    let BeamRequest {
        method,
        path_and_query,
        content_type: req_content_type,
        accept: req_accept,
        actor_override: req_actor_override,
        body: req_body,
    } = *request;
    let url = format!("{}{}", hub_base.trim_end_matches('/'), path_and_query);
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "--http1.1",
        "-sS",
        "-i",
        "--connect-timeout",
        "1.5",
        "-m",
        "10",
        "-H",
        "Expect:",
        "-H",
        "X-Chinwag-Beam: iroh-twine-spoke",
    ]);
    if method.eq_ignore_ascii_case("HEAD") {
        cmd.arg("-I");
    } else {
        cmd.args(["-X", method]);
    }
    if use_custom_resolve
        && let Ok(resolve_spec) = env::var("CHINWAG_CURL_RESOLVE")
        && !resolve_spec.trim().is_empty()
    {
        cmd.args(["--resolve", resolve_spec.trim()]);
    }
    if !identity.api_key.is_empty() {
        cmd.args(["-H", &format!("Authorization: Bearer {}", identity.api_key)]);
    }
    let ascii_actor = req_actor_override
        .filter(|s| !s.is_empty() && s.is_ascii())
        .or_else(|| {
            (!identity.actor_id.is_empty() && identity.actor_id.is_ascii())
                .then_some(identity.actor_id.as_str())
        })
        .unwrap_or(UNCONFIGURED_IDENTITY);
    cmd.args(["-H", &format!("X-Chinwag-Actor: {ascii_actor}")]);
    if !identity.actor_id.is_empty() {
        cmd.args(["-H", &format!("X-Chinwag-Actor-Id: {}", identity.actor_id)]);
    }
    if !identity.machine_name.is_empty() {
        cmd.args([
            "-H",
            &format!("X-Chinwag-Machine: {}", identity.machine_name),
        ]);
    }
    if let Some(ct) = req_content_type
        && !ct.is_empty()
    {
        cmd.args(["-H", &format!("Content-Type: {ct}")]);
    }
    if let Some(acc) = req_accept
        && !acc.is_empty()
    {
        cmd.args(["-H", &format!("Accept: {acc}")]);
    }
    if !req_body.is_empty() && !method.eq_ignore_ascii_case("HEAD") {
        cmd.args(["--data-binary", "@-"]);
    }
    cmd.arg(&url);
    cmd.stdin(
        if req_body.is_empty() || method.eq_ignore_ascii_case("HEAD") {
            Stdio::null()
        } else {
            Stdio::piped()
        },
    );
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::null());

    let mut child = cmd.spawn().ok()?;
    if !req_body.is_empty()
        && !method.eq_ignore_ascii_case("HEAD")
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = stdin.write_all(req_body);
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    let sep = find_double_crlf(&out.stdout)?;
    let header_block = String::from_utf8_lossy(&out.stdout[..sep]).to_string();
    let body = if method.eq_ignore_ascii_case("HEAD") {
        Vec::new()
    } else {
        out.stdout[sep + 4..].to_vec()
    };
    let mut lines = header_block.lines();
    let status_line = lines.next()?.trim().to_string();
    if status_line.contains(" 400 ") && body.windows(12).any(|w| w == b"HTTPS server") {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let lower = key.to_ascii_lowercase();
            if lower == "transfer-encoding"
                || lower == "content-length"
                || lower == "connection"
                || lower == "keep-alive"
            {
                continue;
            }
            headers.push((key.to_string(), v.trim().to_string()));
        }
    }
    Some((status_line, headers, body))
}

fn forward_beam_http_request(
    hub_url: &str,
    fallback_hub_url: &str,
    request: &BeamRequest<'_>,
    identity: &IdentityConfig,
) -> (String, BeamHeaders, Vec<u8>, String) {
    let mut candidates: Vec<(String, bool)> = Vec::new();
    let push_candidate = |list: &mut Vec<(String, bool)>, url: &str, use_resolve: bool| {
        let clean = url.trim_end_matches('/').to_string();
        if clean.is_empty()
            || clean.contains("127.0.0.1:5487")
            || clean.contains("localhost:5487")
            || clean.contains("[::1]:5487")
        {
            return;
        }
        if !list.iter().any(|(u, r)| u == &clean && *r == use_resolve) {
            list.push((clean, use_resolve));
        }
    };

    push_candidate(&mut candidates, hub_url, false);
    if hub_url.starts_with("https://") {
        push_candidate(&mut candidates, hub_url, true);
    }
    if !fallback_hub_url.is_empty() {
        push_candidate(&mut candidates, fallback_hub_url, false);
    }
    for extra in configured_fallback_hub_urls() {
        let use_res = extra.starts_with("https://");
        push_candidate(&mut candidates, &extra, use_res);
    }

    for (cand, use_resolve) in candidates {
        if let Some((status_line, headers, body)) =
            beam_curl_exchange(&cand, request, identity, use_resolve)
        {
            return (status_line, headers, body, cand);
        }
    }
    let err_body = json!({
        "ok": false,
        "error": "chinwag_beam_upstream_unreachable",
        "hub_url": hub_url,
        "fallback_hub_url": fallback_hub_url,
        "actor": identity.handle,
        "machine_name": identity.machine_name
    })
    .to_string()
    .into_bytes();
    (
        "HTTP/1.1 502 Bad Gateway".to_string(),
        vec![("Content-Type".to_string(), "application/json".to_string())],
        err_body,
        hub_url.to_string(),
    )
}

fn handle_beam_stream(
    mut stream: std::net::TcpStream,
    hub_url: &str,
    fallback_hub_url: &str,
    identity: &IdentityConfig,
) {
    use std::io::Read;
    use std::time::Duration;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                if buf.is_empty() && n > 0 && chunk[0] == 0x16 {
                    return;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_double_crlf(&buf) {
                    break pos;
                }
                if buf.len() > 65536 {
                    return;
                }
            }
            Err(_) => return,
        }
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header_str.lines();
    let req_line = match lines.next() {
        Some(l) => l.trim(),
        None => return,
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_target = parts.next().unwrap_or("/");
    let path_and_query = if raw_target.starts_with('/') {
        raw_target.to_string()
    } else {
        format!("/{raw_target}")
    };

    let mut content_length: usize = 0;
    let mut req_content_type: Option<String> = None;
    let mut req_accept: Option<String> = None;
    let mut req_actor_override: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let lower = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            match lower.as_str() {
                "content-length" => content_length = val.parse::<usize>().unwrap_or(0),
                "content-type" => req_content_type = Some(val),
                "accept" => req_accept = Some(val),
                "x-chinwag-actor" => req_actor_override = Some(val),
                _ => {}
            }
        }
    }

    let body_start = header_end + 4;
    while buf.len() < body_start.saturating_add(content_length) && buf.len() < 2 * 1024 * 1024 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let req_body = if buf.len() > body_start {
        let end = std::cmp::min(buf.len(), body_start.saturating_add(content_length));
        &buf[body_start..end]
    } else {
        &[][..]
    };

    let (status_line, headers, resp_body, effective_hub) = forward_beam_http_request(
        hub_url,
        fallback_hub_url,
        &BeamRequest {
            method,
            path_and_query: &path_and_query,
            content_type: req_content_type.as_deref(),
            accept: req_accept.as_deref(),
            actor_override: req_actor_override.as_deref(),
            body: req_body,
        },
        identity,
    );

    let mut resp_head = format!("{status_line}\r\n");
    for (k, v) in headers {
        resp_head.push_str(&format!("{k}: {v}\r\n"));
    }
    resp_head.push_str("X-Chinwag-Beam: iroh-twine-spoke\r\n");
    resp_head.push_str(&format!("X-Chinwag-Beam-Hub: {effective_hub}\r\n"));
    let ascii_beam_actor = if !identity.actor_id.is_empty() && identity.actor_id.is_ascii() {
        identity.actor_id.as_str()
    } else {
        UNCONFIGURED_IDENTITY
    };
    resp_head.push_str(&format!("X-Chinwag-Beam-Actor: {ascii_beam_actor}\r\n"));
    resp_head.push_str(&format!(
        "X-Chinwag-Beam-Machine: {}\r\n",
        identity.machine_name
    ));
    resp_head.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
    resp_head.push_str("Connection: close\r\n\r\n");

    let _ = stream.write_all(resp_head.as_bytes());
    if !method.eq_ignore_ascii_case("HEAD") {
        let _ = stream.write_all(&resp_body);
    }
    let _ = stream.flush();
}

pub fn run_beam_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    if args
        .iter()
        .any(|a| a == "--help" || a == "-h" || a == "help")
    {
        let _ = writeln!(
            stdout,
            "Usage: chinwag beam [--listen 127.0.0.1:5487] [--hub <workbench-url>] [--status | --once]"
        );
        return 0;
    }

    let identity = resolve_identity_config();
    let mut listen_addr = "127.0.0.1:5487".to_string();
    let mut explicit_listen = false;
    let mut hub_url = if identity.mission_control_url.contains("127.0.0.1:5487") {
        identity.fallback_hub_url.clone()
    } else {
        identity.mission_control_url.clone()
    };
    let mut is_status = false;
    let mut is_once = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "beam" => {
                i += 1;
            }
            "--listen" | "-l" if i + 1 < args.len() => {
                listen_addr = args[i + 1].clone();
                explicit_listen = true;
                i += 2;
            }
            "--hub" | "--url" | "-u" if i + 1 < args.len() => {
                hub_url = args[i + 1].trim_end_matches('/').to_string();
                i += 2;
            }
            "--status" => {
                is_status = true;
                i += 1;
            }
            "--once" => {
                is_once = true;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    if is_status {
        let (status_line, _headers, body, effective_hub) = forward_beam_http_request(
            &hub_url,
            &identity.fallback_hub_url,
            &BeamRequest {
                method: "GET",
                path_and_query: "/api/auth/whoami",
                content_type: None,
                accept: Some("application/json"),
                actor_override: None,
                body: &[],
            },
            &identity,
        );
        let hub_ok = status_line.contains(" 200 ");
        let whoami_json: serde_json::Value =
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        let out = json!({
            "ok": hub_ok,
            "command": "chinwag beam",
            "mode": "status",
            "beam_transport": "iroh-twine-spoke",
            "listen": listen_addr,
            "hub_url": hub_url,
            "fallback_hub_url": identity.fallback_hub_url,
            "effective_hub_url": effective_hub,
            "hub_reachable": hub_ok,
            "hub_status_line": status_line,
            "actor_id": identity.actor_id,
            "actor": identity.handle,
            "display_name": identity.display_name,
            "machine_name": identity.machine_name,
            "headers_injected": [
                "X-Chinwag-Actor",
                "X-Chinwag-Actor-Id",
                "X-Chinwag-Machine",
                "X-Chinwag-Beam",
                "Authorization"
            ],
            "whoami": whoami_json
        });
        let _ = writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_default()
        );
        return if hub_ok { 0 } else { 1 };
    }

    if is_once {
        let listener = match std::net::TcpListener::bind(&listen_addr) {
            Ok(l) => l,
            Err(_) if !explicit_listen => match std::net::TcpListener::bind("127.0.0.1:0") {
                Ok(l) => l,
                Err(e) => {
                    let _ = writeln!(stderr, "chinwag beam: failed to bind listener: {e}");
                    return 1;
                }
            },
            Err(e) => {
                let _ = writeln!(stderr, "chinwag beam: failed to bind {listen_addr}: {e}");
                return 1;
            }
        };
        let bound_addr = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| listen_addr.clone());
        let hub_clone = hub_url.clone();
        let fb_clone = identity.fallback_hub_url.clone();
        let id_clone = identity.clone();
        let handle = std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                handle_beam_stream(stream, &hub_clone, &fb_clone, &id_clone);
            }
        });
        let probe_url = format!("http://{bound_addr}/api/auth/whoami");
        let probe_out = Command::new("/usr/bin/curl")
            .args(["-sS", "-m", "8", &probe_url])
            .output();
        let _ = handle.join();
        let (probe_ok, whoami_val) = match probe_out {
            Ok(o) if o.status.success() => {
                let parsed: serde_json::Value =
                    serde_json::from_slice(&o.stdout).unwrap_or(serde_json::Value::Null);
                let ok = parsed.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                (ok, parsed)
            }
            _ => (false, json!(null)),
        };
        let out = json!({
            "ok": probe_ok,
            "command": "chinwag beam",
            "mode": "once",
            "beam_transport": "iroh-twine-spoke",
            "bound_listen": bound_addr,
            "hub_url": hub_url,
            "fallback_hub_url": identity.fallback_hub_url,
            "actor_id": identity.actor_id,
            "actor": identity.handle,
            "display_name": identity.display_name,
            "machine_name": identity.machine_name,
            "whoami": whoami_val
        });
        let _ = writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_default()
        );
        return if probe_ok { 0 } else { 1 };
    }

    let listener = match std::net::TcpListener::bind(&listen_addr) {
        Ok(l) => l,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::AddrInUse
                && env::var("CHINWAG_IS_PRIMARY_HUB")
                    .map(|v| matches!(v.trim(), "1" | "true"))
                    .unwrap_or(false)
            {
                let msg = json!({
                    "ok": true,
                    "event": "chinwag_beam_hub_already_active",
                    "listen": listen_addr,
                    "machine_name": identity.machine_name,
                    "actor": identity.handle
                });
                let _ = writeln!(stdout, "{msg}");
                return 0;
            }
            let _ = writeln!(stderr, "chinwag beam: failed to bind {listen_addr}: {e}");
            return 1;
        }
    };

    let banner = json!({
        "ok": true,
        "event": "chinwag_beam_listening",
        "beam_transport": "iroh-twine-spoke",
        "listen": listen_addr,
        "hub_url": hub_url,
        "fallback_hub_url": identity.fallback_hub_url,
        "actor_id": identity.actor_id,
        "actor": identity.handle,
        "machine_name": identity.machine_name
    });
    let _ = writeln!(stdout, "{banner}");
    let _ = stdout.flush();

    if listen_addr == "127.0.0.1:5487"
        && let Ok(v6_listener) = std::net::TcpListener::bind("[::1]:5487")
    {
        let hub_v6 = hub_url.clone();
        let fb_v6 = identity.fallback_hub_url.clone();
        let id_v6 = identity.clone();
        std::thread::spawn(move || {
            for stream in v6_listener.incoming().flatten() {
                let hc = hub_v6.clone();
                let fc = fb_v6.clone();
                let ic = id_v6.clone();
                std::thread::spawn(move || {
                    handle_beam_stream(stream, &hc, &fc, &ic);
                });
            }
        });
    }

    for stream in listener.incoming().flatten() {
        let hub_clone = hub_url.clone();
        let fb_clone = identity.fallback_hub_url.clone();
        let id_clone = identity.clone();
        std::thread::spawn(move || {
            handle_beam_stream(stream, &hub_clone, &fb_clone, &id_clone);
        });
    }
    0
}

pub fn run_relay_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    if args
        .iter()
        .any(|a| a == "--help" || a == "-h" || a == "help")
    {
        let _ = writeln!(
            stdout,
            "Usage:\n  \
             chinwag relay <status | send | reply | beam> [--config <path/to/relay.toml>]\n  \
             chinwag relay send [--config <relay.toml>] [--seat <SEAT|ALL>] [--ticket <TICKET-ID>] [--channel <#channel>] [--title \"<title>\"] --message \"<text>\"\n  \
             chinwag reply [--url <workbench-url>] --channel <#channel> --from <SEAT> --message \"<text>\" [--run <run-id>] [--ticket <TICKET-ID>]\n  \
             chinwag beam [--listen 127.0.0.1:5487] [--hub <workbench-url>] [--status | --once]"
        );
        return 0;
    }

    let sub = args.first().map(|s| s.as_str()).unwrap_or("status");
    match sub {
        "beam" => run_beam_cli(&args[1..], stdout, stderr),
        "status" => {
            let mut explicit_config: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--config" && i + 1 < args.len() {
                    explicit_config = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let (config_path, cfg) = match load_relay_config(explicit_config.as_deref()) {
                Ok(pair) => pair,
                Err(err_msg) => {
                    let _ = writeln!(stderr, "chinwag relay status: {err_msg}");
                    return 2;
                }
            };
            let routes: Vec<_> = cfg
                .routes
                .iter()
                .map(|r| {
                    json!({
                        "seat": r.seat,
                        "channel": r.channel,
                        "listener_prefix": r.listener_prefix.as_deref().unwrap_or(&r.seat),
                        "webhook_configured": resolve_route_webhook_url(r).is_some(),
                        "direct_reports": r.direct_reports,
                    })
                })
                .collect();
            let report = json!({
                "ok": true,
                "engine": "chinwag-rust-relay",
                "config_path": config_path.display().to_string(),
                "route_count": routes.len(),
                "routes": routes,
            });
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
            0
        }
        "reply" | "post" => {
            let identity = resolve_identity_config();
            let mut channel = String::new();
            let mut from_seat: Option<String> = None;
            let mut message = String::new();
            let mut run_id = format!("chinwag-reply-{}", now_ms());
            let mut item_key = String::new();
            let mut mission_control_url = identity.mission_control_url.clone();

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--channel" | "-c" if i + 1 < args.len() => {
                        channel = args[i + 1].clone();
                        i += 2;
                    }
                    "--from" | "--seat" | "-f" if i + 1 < args.len() => {
                        from_seat = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--url" | "-u" if i + 1 < args.len() => {
                        mission_control_url = args[i + 1].trim_end_matches('/').to_string();
                        i += 2;
                    }
                    "--message" | "--body" | "-m" if i + 1 < args.len() => {
                        message = args[i + 1].clone();
                        i += 2;
                    }
                    "--run" | "-r" if i + 1 < args.len() => {
                        run_id = args[i + 1].clone();
                        i += 2;
                    }
                    "--item" | "--ticket" | "-t" if i + 1 < args.len() => {
                        item_key = args[i + 1].clone();
                        i += 2;
                    }
                    other => {
                        if message.is_empty() {
                            message = other.to_string();
                        } else {
                            message.push(' ');
                            message.push_str(other);
                        }
                        i += 1;
                    }
                }
            }

            if message.trim().is_empty() || channel.trim().is_empty() {
                let _ = writeln!(
                    stderr,
                    "Usage: chinwag reply [--url <workbench-url>] --channel <#channel> --from <SEAT> --message \"<text>\" [--run <run-id>] [--ticket <TICKET-ID>]"
                );
                return 2;
            }

            let resolved_from = match from_seat {
                Some(s) if !s.trim().is_empty() => s,
                _ if identity.configured => identity.handle.clone(),
                _ => {
                    let _ = writeln!(
                        stderr,
                        "chinwag reply: sender identity is unconfigured; pass --from <SEAT> or configure ~/.chinwag/identity.toml"
                    );
                    return 2;
                }
            };

            let is_human_handle = resolved_from.starts_with("● ");
            let sender_label = if is_human_handle {
                resolved_from.clone()
            } else {
                format!(
                    "[{}]",
                    resolved_from
                        .trim_matches(|c| c == '[' || c == ']')
                        .to_ascii_uppercase()
                )
            };
            let sender_cast = if is_human_handle { "●" } else { "■" };

            let mut role_str = format!(
                "Seat {} · Chinwag Reply ({})",
                resolved_from.to_ascii_uppercase(),
                identity.machine_name
            );
            if role_str.len() > 76 {
                role_str.truncate(76);
            }
            let mut engine_str = format!("chinwag reply ({})", identity.machine_name);
            if engine_str.len() > 76 {
                engine_str.truncate(76);
            }

            let post_payload = json!({
                "channelId": channel,
                "sender": sender_label,
                "senderCast": sender_cast,
                "role": role_str,
                "engine": engine_str,
                "body": format!("{} `[relay-receipt run={}]`", message.trim(), run_id),
                "itemKey": item_key
            });

            let effective_identity = if !is_human_handle {
                resolve_agent_relay_identity(&resolved_from, &identity)
            } else {
                identity.clone()
            };
            let auth_key_scope = if !is_human_handle {
                "agent-relay.key"
            } else {
                "operator-api.key"
            };

            let payload_str = post_payload.to_string();
            let (mut http_ok, mut http_code, mut effective_endpoint) =
                post_mission_control_with_fallback(
                    &mission_control_url,
                    "/api/comms/channel",
                    &payload_str,
                    &effective_identity,
                );
            if !http_ok {
                let (ok2, code2, ep2) = post_mission_control_with_fallback(
                    &mission_control_url,
                    "/api/comms/channels",
                    &payload_str,
                    &effective_identity,
                );
                if ok2 {
                    http_ok = ok2;
                    http_code = code2;
                    effective_endpoint = ep2;
                }
            }

            let out = json!({
                "ok": http_ok,
                "action": "reply",
                "channel": channel,
                "from": resolved_from,
                "actor": effective_identity.handle,
                "actor_id": effective_identity.actor_id,
                "auth_key_scope": auth_key_scope,
                "machine_name": effective_identity.machine_name,
                "run_id": run_id,
                "item_key": item_key,
                "mission_control_url": mission_control_url,
                "effective_endpoint": effective_endpoint,
                "http_status": http_code,
                "delivered_to_workbench": http_ok,
                "ui_url": mission_control_url
            });
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string_pretty(&out).unwrap_or_default()
            );
            0
        }
        "send" | "dispatch" => {
            let mut explicit_config: Option<PathBuf> = None;
            let mut target_seat = "ALL".to_string();
            let mut ticket = String::new();
            let mut title = "Relay Message from Chinwag Workbench".to_string();
            let mut message = String::new();
            let mut reply_channel = String::new();

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--config" if i + 1 < args.len() => {
                        explicit_config = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--seat" | "--to" | "-s" if i + 1 < args.len() => {
                        target_seat = args[i + 1].to_ascii_uppercase();
                        i += 2;
                    }
                    "--ticket" | "--item" | "-t" if i + 1 < args.len() => {
                        ticket = args[i + 1].clone();
                        i += 2;
                    }
                    "--title" if i + 1 < args.len() => {
                        title = args[i + 1].clone();
                        i += 2;
                    }
                    "--channel" | "-c" if i + 1 < args.len() => {
                        reply_channel = args[i + 1].clone();
                        i += 2;
                    }
                    "--message" | "--body" | "-m" if i + 1 < args.len() => {
                        message = args[i + 1].clone();
                        i += 2;
                    }
                    other => {
                        if message.is_empty() {
                            message = other.to_string();
                        } else {
                            message.push(' ');
                            message.push_str(other);
                        }
                        i += 1;
                    }
                }
            }

            if message.trim().is_empty() {
                let _ = writeln!(
                    stderr,
                    "Usage: chinwag relay send [--config <relay.toml>] [--seat <SEAT|ALL>] [--ticket <TICKET-ID>] [--channel <#channel>] [--title \"<title>\"] --message \"<text>\""
                );
                return 2;
            }

            let (_config_path, cfg) = match load_relay_config(explicit_config.as_deref()) {
                Ok(pair) => pair,
                Err(err_msg) => {
                    let _ = writeln!(stderr, "chinwag relay send: {err_msg}");
                    return 2;
                }
            };

            let run_ts = now_ms();
            let mut receipts = Vec::new();
            for route in &cfg.routes {
                let seat_upper = route.seat.to_ascii_uppercase();
                let matches = target_seat == "ALL" || target_seat == seat_upper;
                if !matches {
                    continue;
                }
                let listener_prefix = route.listener_prefix.as_deref().unwrap_or(&route.seat);
                let effective_channel = if reply_channel.is_empty() {
                    route.channel.as_str()
                } else {
                    reply_channel.as_str()
                };
                let ticket_slug = if ticket.is_empty() {
                    "direct".to_string()
                } else {
                    ticket.to_ascii_lowercase()
                };
                let run_id = format!(
                    "chinwag-relay-{}-{}-{}",
                    route.seat.to_ascii_lowercase(),
                    ticket_slug,
                    run_ts
                );
                let subj = if ticket.is_empty() {
                    format!("[Chinwag] {listener_prefix}: {title}")
                } else {
                    format!("[Chinwag] {listener_prefix} | {ticket}: {title}")
                };
                let msg = format!(
                    "{subj}\n\
                    Run: {run_id}\n\
                    Receipt marker: [relay-receipt run={run_id}]\n\n\
                    {message}\n\n\
                    Reply via:\n\
                    `chinwag reply --channel \"{effective_channel}\" --from \"{}\" --run \"{run_id}\" --message \"<your reply>\"`",
                    route.seat
                );

                let (webhook_delivered, webhook_http_code) =
                    if let Some(url) = resolve_route_webhook_url(route) {
                        post_webhook(&url, &msg)
                    } else {
                        (false, 0)
                    };

                receipts.push(json!({
                    "seat": route.seat,
                    "listener_prefix": listener_prefix,
                    "channel": effective_channel,
                    "run_id": run_id,
                    "ticket": ticket,
                    "webhook_delivered": webhook_delivered,
                    "webhook_http_status": webhook_http_code,
                }));
            }

            if receipts.is_empty() {
                let _ = writeln!(
                    stderr,
                    "chinwag relay send: no configured route matched seat '{target_seat}'"
                );
                return 2;
            }

            let out = json!({
                "ok": true,
                "action": "send",
                "target": target_seat,
                "ticket": ticket,
                "reply_channel": reply_channel,
                "receipts": receipts
            });
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string_pretty(&out).unwrap_or_default()
            );
            0
        }
        _ => {
            let _ = writeln!(
                stderr,
                "Usage: chinwag relay <status | send | reply | beam> [--config <relay.toml>]"
            );
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn relay_help_flags_do_not_broadcast() {
        for flag in ["--help", "-h", "help"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let args = vec!["send".to_string(), flag.to_string()];
            let code = run_relay_cli(&args, &mut out, &mut err);
            assert_eq!(code, 0);
            let out_str = String::from_utf8_lossy(&out);
            assert!(out_str.contains("Usage:"));
            assert!(err.is_empty());

            let mut out2 = Vec::new();
            let mut err2 = Vec::new();
            let args2 = vec!["reply".to_string(), flag.to_string()];
            let code2 = run_relay_cli(&args2, &mut out2, &mut err2);
            assert_eq!(code2, 0);
            assert!(String::from_utf8_lossy(&out2).contains("Usage:"));
            assert!(err2.is_empty());
        }
    }

    #[test]
    fn relay_send_empty_message_is_rejected() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let args = vec![
            "send".to_string(),
            "--seat".to_string(),
            "BUILD".to_string(),
        ];
        let code = run_relay_cli(&args, &mut out, &mut err);
        assert_eq!(code, 2);
        assert!(out.is_empty());
        assert!(String::from_utf8_lossy(&err).contains("Usage: chinwag relay send"));
    }

    #[test]
    fn relay_send_unconfigured_fails_closed() {
        let _guard = ENV_LOCK.lock().unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let args = vec![
            "send".to_string(),
            "--config".to_string(),
            "/nonexistent/acme/relay.toml".to_string(),
            "--seat".to_string(),
            "BUILD".to_string(),
            "--message".to_string(),
            "hello".to_string(),
        ];
        let code = run_relay_cli(&args, &mut out, &mut err);
        assert_eq!(code, 2);
        assert!(out.is_empty());
        assert!(String::from_utf8_lossy(&err).contains("relay_config_unreadable"));
    }

    #[test]
    fn beam_help_exits_cleanly() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let args = vec!["--help".to_string()];
        let code = run_beam_cli(&args, &mut out, &mut err);
        assert_eq!(code, 0);
        assert!(String::from_utf8_lossy(&out).contains("Usage: chinwag beam"));
        assert!(err.is_empty());
    }

    #[test]
    fn agent_relay_identity_preserves_generic_seat() {
        let base = IdentityConfig {
            configured: true,
            actor_id: "actor-alice".to_string(),
            handle: "Alice".to_string(),
            display_name: "Alice".to_string(),
            machine_name: "acme-node-01".to_string(),
            mission_control_url: "http://127.0.0.1:5487".to_string(),
            fallback_hub_url: "http://127.0.0.1:5488".to_string(),
            api_key: "fallback-test-key".to_string(),
        };
        let build_id = resolve_agent_relay_identity("BUILD", &base);
        assert_eq!(build_id.actor_id, "agent-build");
        assert_eq!(build_id.handle, "[BUILD]");
        assert_eq!(build_id.display_name, "BUILD Seat Relay");
    }

    #[test]
    fn clean_home_never_infers_personal_identity_from_hostnames() {
        for host in ["lab-01", "lab-unicorn", "acme-workstation"] {
            let id = resolve_identity_config_from(
                "/nonexistent-home",
                host,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            );
            assert!(!id.configured, "host {host} must start unconfigured");
            assert_eq!(id.actor_id, UNCONFIGURED_IDENTITY);
            assert_eq!(id.handle, UNCONFIGURED_IDENTITY);
            assert_eq!(id.display_name, UNCONFIGURED_IDENTITY);
            assert_eq!(id.machine_name, host);
        }

        // Partial identity (`actor-river` without handle) must never invent a founder handle.
        let partial = resolve_identity_config_from(
            "/nonexistent-home",
            "lab-01",
            None,
            Some("actor-river"),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert!(!partial.configured);
        assert_eq!(partial.actor_id, "actor-river");
        assert_eq!(partial.handle, UNCONFIGURED_IDENTITY);
        assert_eq!(partial.display_name, UNCONFIGURED_IDENTITY);
    }
}
