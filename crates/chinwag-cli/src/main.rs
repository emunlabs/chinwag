#![forbid(unsafe_code)]

// `[[bin]] name = "chinwag"` sets `test = false` in Cargo.toml because its unit
// tests live under `lib.rs` (where `extern crate self as chinwag_cli` exposes
// `#[cfg(test)]` trust helpers without expanding production API surface).
// Gate bin items on `#[cfg(not(test))]` so `cargo clippy --all-targets` does not
// recompile those lib-only test modules against the non-test `chinwag_cli` lib.
#[cfg(not(test))]
mod bus_run;
#[cfg(not(test))]
mod cleanroom_cli_run;
#[cfg(not(test))]
mod feature_cli_run;
#[cfg(not(test))]
mod relay_run;
#[cfg(not(test))]
mod ui_auth;
#[cfg(not(test))]
mod ui_sse;
#[cfg(not(test))]
mod ui_workbench_run;

#[cfg(not(test))]
use std::io::Write;
#[cfg(not(test))]
use std::process::ExitCode;

#[cfg(test)]
fn main() {}

#[cfg(not(test))]
fn main() -> ExitCode {
    let raw_os: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let all_utf8: Option<Vec<String>> = raw_os
        .iter()
        .map(|s| s.to_str().map(|v| v.to_string()))
        .collect();
    let is_chinwag_prog = raw_os
        .first()
        .and_then(|p| std::path::Path::new(p).file_name())
        .and_then(|n| n.to_str())
        == Some("chinwag");
    if let (true, Some(raw_args)) = (is_chinwag_prog, all_utf8) {
        if raw_args.get(1).map(|s| s.as_str()) == Some("onboard") {
            let identity = relay_run::resolve_identity_config();
            let fleet_summary = relay_run::detect_enrolled_fleet_summary();
            let mut mission_control_url = identity.mission_control_url.clone();
            let mut idx = 2;
            while idx < raw_args.len() {
                if (raw_args[idx] == "--url" || raw_args[idx] == "-u") && idx + 1 < raw_args.len() {
                    mission_control_url = raw_args[idx + 1].trim_end_matches('/').to_string();
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
            let wizard_url = format!("{}/?onboard=1", mission_control_url.trim_end_matches('/'));
            let is_json = raw_args.iter().any(|a| a == "--json");
            let has_tool = |name: &str| {
                std::env::var_os("PATH")
                    .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
                    .unwrap_or(false)
                    || std::path::Path::new("/opt/homebrew/bin")
                        .join(name)
                        .exists()
                    || std::path::Path::new("/usr/local/bin").join(name).exists()
                    || std::path::Path::new("/usr/bin").join(name).exists()
            };
            let has_tart = has_tool("tart");
            let has_softnet = has_tool("softnet");
            let has_node = has_tool("node");
            let has_git = has_tool("git");
            let has_dagu = has_tool("dagu");
            let cleanroom_vm_slots = fleet_summary.cleanroom_vm_slots;
            let enrolled_peers = fleet_summary.enrolled_peers;
            let enrolled_seats = fleet_summary.enrolled_seats;
            if is_json {
                let payload = serde_json::json!({
                    "ok": true,
                    "command": "chinwag onboard",
                    "configured": identity.configured,
                    "actor": identity.handle,
                    "actor_id": identity.actor_id,
                    "display_name": identity.display_name,
                    "machine_name": identity.machine_name,
                    "mission_control_url": mission_control_url,
                    "invariants": ["INV-ONBOARD-01", "INV-ROUTE-01", "INV-MERGE-01"],
                    "enrolled_peers": enrolled_peers,
                    "enrolled_seats": enrolled_seats,
                    "preflight": {
                        "tart_installed": has_tart,
                        "softnet_installed": has_softnet,
                        "node_installed": has_node,
                        "git_installed": has_git,
                        "dagu_installed": has_dagu,
                        "enrolled_peers": enrolled_peers,
                        "cleanroom_vm_slots_fleet_target": cleanroom_vm_slots
                    },
                    "wizard_url": wizard_url
                });
                let _ = writeln!(std::io::stdout().lock(), "{payload}");
                return ExitCode::SUCCESS;
            }
            let status_label = if identity.configured {
                "configured"
            } else {
                "unconfigured (run owner enrollment or create ~/.chinwag/identity.toml)"
            };
            let _ = writeln!(
                std::io::stdout().lock(),
                "Chinwag First-Run Onboarding (INV-ONBOARD-01 · INV-ROUTE-01 · INV-MERGE-01)\n\
                 1. Identity: {} ({}) on {} [{}]\n\
                 2. Peer Mesh & Cleanroom Swarm: {} enrolled peer(s), {} VM slot(s) (Tart: {has_tart}, Softnet: {has_softnet})\n\
                 3. Roster & Trust Authority: {} enrolled seat(s) from external offline-roster.json\n\
                 4. Model Providers: configured per-seat via ~/.chinwag/providers.json and .chinwag/fleet.toml\n\
                 5. Local State & Memory: .chinwag/state.crdb + LEANN CSR index\n\
                 6. Loopback Workbench Wizard: {wizard_url}",
                identity.handle,
                identity.actor_id,
                identity.machine_name,
                status_label,
                enrolled_peers,
                cleanroom_vm_slots,
                enrolled_seats
            );
            return ExitCode::SUCCESS;
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("env") {
            let code = cleanroom_cli_run::run_env_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("runner") {
            let code = cleanroom_cli_run::run_runner_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("bus") {
            // The daemon's async handlers also write diagnostics. Holding a
            // process-wide stdio lock across its runtime blocks those workers
            // before they can acknowledge a persisted remote original.
            let code = bus_run::run_bus_cli(
                &raw_args[2..],
                &mut std::io::stdout(),
                &mut std::io::stderr(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("release") {
            let code = bus_run::run_release_cli(
                &raw_args[2..],
                &mut std::io::stdout(),
                &mut std::io::stderr(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("history") {
            return ExitCode::from(chinwag_history_archive::run_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            ));
        }
        if matches!(raw_args.get(1).map(|s| s.as_str()), Some("tasks" | "task")) {
            let _ = chinwag_cli::live_coord::emit_live_coord_delta_from_cwd(&mut std::io::stderr());
            let code = chinwag_cli::board::run_tasks_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("board") {
            let code = chinwag_cli::board::run_board_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("ci-report") {
            let _ = chinwag_cli::live_coord::emit_live_coord_delta_from_cwd(&mut std::io::stderr());
            let code = chinwag_cli::board::run_ci_report_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("agent") {
            let code = chinwag_cli::cursor_import::run_agent_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("openspec") {
            let _ = chinwag_cli::live_coord::emit_live_coord_delta_from_cwd(&mut std::io::stderr());
            let code = feature_cli_run::run_openspec_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("plugin") {
            let code = feature_cli_run::run_plugin_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("cwcard") {
            let code = feature_cli_run::run_cwcard_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("bond") {
            let code = feature_cli_run::run_bond_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if matches!(
            raw_args.get(1).map(|s| s.as_str()),
            Some("ui" | "workbench")
        ) {
            let code = ui_workbench_run::run_ui_workbench_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("a509") {
            let code = feature_cli_run::run_a509_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if matches!(
            raw_args.get(1).map(|s| s.as_str()),
            Some("regression" | "regressions")
        ) {
            let code = chinwag_cli::regression_ratchet::run_regression_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("omp-merge-gate") {
            let code = chinwag_cli::omp_merge_gate::run_omp_merge_gate_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("ui-gate") {
            let code = chinwag_cli::ui_gate_run::run_ui_gate(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("beam") {
            let code = relay_run::run_beam_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("relay") {
            let code = relay_run::run_relay_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("slack") {
            let code = chinwag_cli::slack::run_slack_cli(
                &raw_args[2..],
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
        if raw_args.get(1).map(|s| s.as_str()) == Some("reply")
            || raw_args.get(1).map(|s| s.as_str()) == Some("post")
        {
            let mut forwarded = vec!["reply".to_string()];
            forwarded.extend_from_slice(&raw_args[2..]);
            let code = relay_run::run_relay_cli(
                &forwarded,
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
            return ExitCode::from(code);
        }
    }

    let mut args = std::env::args_os();
    let program = args.next().unwrap_or_default();
    match chinwag_cli::dispatch(&program, args) {
        chinwag_cli::Dispatch::Immediate(result) => {
            if std::io::stdout()
                .lock()
                .write_all(result.stdout().as_bytes())
                .is_err()
                || std::io::stderr()
                    .lock()
                    .write_all(result.stderr().as_bytes())
                    .is_err()
            {
                return ExitCode::FAILURE;
            }
            ExitCode::from(result.code())
        }
        chinwag_cli::Dispatch::Serve(request) => {
            ExitCode::from(chinwag_cli::run_mcp_stdio(request, &mut std::io::stderr()))
        }
        chinwag_cli::Dispatch::ServeHttp(request) => {
            use std::io::IsTerminal;
            if std::io::stdin().is_terminal() {
                let _ = writeln!(
                    std::io::stderr(),
                    "chinwag: HTTP requires exactly 32 secret bytes and EOF from piped stdin"
                );
                return ExitCode::from(2);
            }
            ExitCode::from(chinwag_cli::run_mcp_http(
                request,
                &mut std::io::stdin().lock(),
                &mut std::io::stdout().lock(),
                &mut std::io::stderr(),
            ))
        }
        chinwag_cli::Dispatch::Configure(request) => ExitCode::from(chinwag_cli::run_configure(
            request,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        )),
        chinwag_cli::Dispatch::Init(request) => ExitCode::from(chinwag_cli::run_init(
            request,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        )),
        chinwag_cli::Dispatch::AgentDispatchStatus(repo) => {
            ExitCode::from(chinwag_cli::run_agent_dispatch_status(
                repo,
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            ))
        }
        chinwag_cli::Dispatch::AgentDispatchNetwork(request) => {
            ExitCode::from(chinwag_cli::run_agent_dispatch_network(
                request,
                &mut std::io::stdin().lock(),
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            ))
        }
        chinwag_cli::Dispatch::AgentDispatch(request) => {
            let _ = chinwag_cli::live_coord::emit_live_coord_delta_from_cwd(&mut std::io::stderr());
            ExitCode::from(chinwag_cli::run_agent_dispatch(
                request,
                &mut std::io::stdin().lock(),
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            ))
        }
        chinwag_cli::Dispatch::Memory(request) => {
            let _ = chinwag_cli::live_coord::emit_live_coord_delta_from_cwd(&mut std::io::stderr());
            ExitCode::from(chinwag_cli::run_memory(
                request,
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            ))
        }
    }
}
