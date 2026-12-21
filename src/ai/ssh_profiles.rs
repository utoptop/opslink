//! Structured, audited SSH deep diagnostic profiles and tool specs.
//!
//! Zero arbitrary shell interpolation: all 14 profiles execute a fixed, audited
//! Python 3 stdlib script with structured JSON parameters transmitted strictly on stdin.

use std::sync::LazyLock;
use std::time::{Duration, Instant};

use chrono::Utc;
use rusqlite::params;
use russh::ChannelMsg;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::ai::redactor::redact_sensitive;
use crate::ai::tools::{ToolExecutionOutcome, ToolSpec};
use crate::db::models::NewAuditLog;
use crate::error::{AppError, AppResult};
use crate::monitor::docker::validate_container_id;
use crate::ssh::ManagedSshSession;
use crate::state::AppState;

pub const PROFILE_NAMES: &[&str] = &[
    "system_health",
    "process_resources",
    "process_memory",
    "docker_memory",
    "docker_health",
    "cgroup_memory",
    "network_connections",
    "disk_usage",
    "system_logs",
    "oom_analysis",
    "haproxy_memory",
    "haproxy_runtime",
    "haproxy_config",
    "nginx_config",
];

pub const SSH_SESSION_TOOLS: &[&str] = &[
    "ssh_session_open",
    "ssh_session_status",
    "ssh_session_close",
    "ssh_diagnostic",
];

const MAX_REMOTE_OUTPUT_BYTES: usize = 256 * 1024;
const DEFAULT_DIAG_TIMEOUT_SECS: u64 = 40;

static PYTHON_DIAG_CMD: LazyLock<String> = LazyLock::new(|| {
    format!(
        "python3 -I -B -c '{}'",
        include_str!("ssh_diagnostic.py").replace('\'', "'\\''")
    )
});

/// Tool specifications for controlled SSH diagnostic sessions & 14 deep profiles.
pub fn ssh_diagnostic_tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "ssh_session_open",
            description: "L0 READ-ONLY (deep_diagnostic mode): Open a controlled, time-bounded SSH diagnostic session bound to the current user and target host, reusing OpsLink's multiplexed SSH pool. Never exposes SSH credentials.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "description": "Target host name or ID (required in multi-host mode)."
                    },
                    "ttl_secs": {
                        "type": "integer",
                        "description": "Session lifetime in seconds (60 to 900, default 300)."
                    },
                    "purpose": {
                        "type": "string",
                        "description": "Short description of the diagnostic investigation."
                    }
                }
            }),
        },
        ToolSpec {
            name: "ssh_session_status",
            description: "L0 READ-ONLY (deep_diagnostic mode): Inspect status, remaining TTL, active channels, and command count of the current user's controlled SSH diagnostic session(s).",
            parameters: json!({
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "description": "Optional target host name or ID."
                    },
                    "session_id": {
                        "type": "string",
                        "description": "Optional diagnostic session ID returned by ssh_session_open."
                    }
                }
            }),
        },
        ToolSpec {
            name: "ssh_session_close",
            description: "L0 READ-ONLY (deep_diagnostic mode): Close a controlled SSH diagnostic session early and cancel any in-flight probes.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "description": "Target host name or ID."
                    },
                    "session_id": {
                        "type": "string",
                        "description": "Diagnostic session ID to close."
                    }
                },
                "required": ["session_id"]
            }),
        },
        ToolSpec {
            name: "ssh_diagnostic",
            description: "L0 READ-ONLY (deep_diagnostic mode): Run one of 14 audited structured server diagnostic profiles over the pooled SSH connection with zero shell injection. Profiles: system_health, process_resources, process_memory, docker_memory, docker_health, cgroup_memory, network_connections, disk_usage, system_logs, oom_analysis, haproxy_memory, haproxy_runtime, haproxy_config, nginx_config.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "description": "Target host name or ID (required in multi-host mode)."
                    },
                    "session_id": {
                        "type": "string",
                        "description": "Optional diagnostic session ID from ssh_session_open (auto-reuses or opens a bound session if omitted)."
                    },
                    "profile": {
                        "type": "string",
                        "enum": [
                            "system_health",
                            "process_resources",
                            "process_memory",
                            "docker_memory",
                            "docker_health",
                            "cgroup_memory",
                            "network_connections",
                            "disk_usage",
                            "system_logs",
                            "oom_analysis",
                            "haproxy_memory",
                            "haproxy_runtime",
                            "haproxy_config",
                            "nginx_config"
                        ],
                        "description": "Audited read-only diagnostic profile to execute."
                    },
                    "container": {
                        "type": "string",
                        "description": "Optional Docker container name or ID (for docker_memory, docker_health, cgroup_memory, process_memory, haproxy_*, nginx_config)."
                    },
                    "pid": {
                        "type": "integer",
                        "description": "Optional Linux PID (for process_memory or cgroup_memory)."
                    },
                    "process_name": {
                        "type": "string",
                        "description": "Optional process name filter (for process_memory)."
                    },
                    "name_filter": {
                        "type": "string",
                        "description": "Optional process name/cmdline filter (for process_resources)."
                    },
                    "sort_by": {
                        "type": "string",
                        "enum": ["rss", "cpu", "threads", "fds"],
                        "description": "Sort key for process_resources."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max rows for process_resources (1..30)."
                    },
                    "sample_count": {
                        "type": "integer",
                        "description": "Repeated samples count (1..6) for system_health, process_memory, docker_memory, haproxy_memory."
                    },
                    "interval_secs": {
                        "type": "integer",
                        "description": "Seconds between repeated samples (1..5)."
                    },
                    "include_history_minutes": {
                        "type": "integer",
                        "description": "Lookback window in minutes (5..1440, default 60) for SQLite container memory history in docker_memory/haproxy_memory."
                    },
                    "port": {
                        "type": "integer",
                        "description": "Optional TCP/UDP port filter for network_connections (1..65535)."
                    },
                    "process": {
                        "type": "string",
                        "description": "Optional process filter for network_connections."
                    },
                    "state": {
                        "type": "string",
                        "enum": ["all", "established", "listen", "time_wait", "close_wait"],
                        "description": "Socket state filter for network_connections."
                    },
                    "unit": {
                        "type": "string",
                        "description": "Optional systemd unit name for system_logs."
                    },
                    "priority": {
                        "type": "string",
                        "enum": ["emerg", "alert", "crit", "err", "warning", "notice", "info"],
                        "description": "Optional log priority filter for system_logs."
                    },
                    "since_minutes": {
                        "type": "integer",
                        "description": "Lookback minutes for system_logs (5..1440)."
                    },
                    "lines": {
                        "type": "integer",
                        "description": "Max log lines for system_logs or oom_analysis (10..200)."
                    },
                    "kernel_only": {
                        "type": "boolean",
                        "description": "If true, inspect kernel ring buffer logs in system_logs."
                    },
                    "validate": {
                        "type": "boolean",
                        "description": "Run read-only syntax check (haproxy -c / nginx -t) for haproxy_config / nginx_config (default true)."
                    }
                },
                "required": ["profile"]
            }),
        },
    ]
}

/// Tool spec for reading user-authorized, redacted collaborative SSH terminal output.
pub fn collab_terminal_tool_spec() -> ToolSpec {
    ToolSpec {
        name: "read_shared_terminal",
        description: "L0 READ-ONLY (collab_terminal / terminal AI mode): Read secret-redacted, ANSI-stripped recent output from an interactive SSH terminal that the current user explicitly shared on the target host.",
        parameters: json!({
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Target host name or ID."
                },
                "terminal_id": {
                    "type": "string",
                    "description": "Optional specific shared terminal ID."
                },
                "tail_lines": {
                    "type": "integer",
                    "description": "Number of recent output lines to read (10..300, default 120)."
                }
            }
        }),
    }
}

/// Tool spec for directly typing/executing commands in a live PTY terminal where the owner
/// explicitly enabled 'AI 接管终端' (`control_enabled = true`).
pub fn terminal_control_tool_spec() -> ToolSpec {
    ToolSpec {
        name: "terminal_send_input",
        description: "LIVE TERMINAL CONTROL TOOL: Sends a command or key sequence directly into the user's active interactive SSH PTY terminal so the user watches live execution in xterm.js. ONLY succeeds when the terminal owner explicitly enabled 'AI 接管终端' on that exact terminal tab. Waits briefly and returns the fresh redacted terminal screen tail.",
        parameters: json!({
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Target host name or ID."
                },
                "terminal_id": {
                    "type": "string",
                    "description": "Target terminal session ID (optional if only one controlled terminal is open on this host)."
                },
                "command": {
                    "type": "string",
                    "description": "Command text to send into the live terminal (newline appended when execute=true). Use '^C' to send Ctrl+C interrupt."
                },
                "execute": {
                    "type": "boolean",
                    "description": "Whether to press Enter (append \\r) after typing command (default true)."
                },
                "wait_ms": {
                    "type": "integer",
                    "description": "Milliseconds to wait for live PTY output before returning tail (200..4000, default 900)."
                }
            },
            "required": ["command"]
        }),
    }
}

fn validate_safe_ident(val: &str, field: &str) -> AppResult<String> {
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:@-".contains(&b))
    {
        return Err(AppError::BadRequest(format!(
            "Invalid structured parameter '{field}'"
        )));
    }
    Ok(trimmed.to_string())
}

/// Strictly validates and normalizes structured parameters for `ssh_diagnostic`.
/// Rejects any unknown, malformed, or out-of-range values before touching SSH.
pub fn validate_profile_params(args: &Value) -> AppResult<(String, Value)> {
    let profile = args
        .get("profile")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !PROFILE_NAMES.contains(&profile) {
        return Err(AppError::BadRequest(format!(
            "Unsupported diagnostic profile '{profile}'. Allowed: {}",
            PROFILE_NAMES.join(", ")
        )));
    }

    let mut clean = serde_json::Map::new();

    if let Some(c) = args
        .get("container")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let valid = validate_container_id(c)?;
        clean.insert("container".into(), json!(valid));
    }
    if let Some(pid) = args.get("pid").and_then(Value::as_i64) {
        if !(1..=4_194_304).contains(&pid) {
            return Err(AppError::BadRequest("pid must be between 1 and 4194304".into()));
        }
        clean.insert("pid".into(), json!(pid));
    }
    if let Some(pn) = args
        .get("process_name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        clean.insert(
            "process_name".into(),
            json!(validate_safe_ident(pn, "process_name")?),
        );
    }
    if let Some(nf) = args
        .get("name_filter")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        clean.insert(
            "name_filter".into(),
            json!(validate_safe_ident(nf, "name_filter")?),
        );
    }
    if let Some(sb) = args.get("sort_by").and_then(Value::as_str) {
        if !matches!(sb, "rss" | "cpu" | "threads" | "fds") {
            return Err(AppError::BadRequest("Invalid sort_by value".into()));
        }
        clean.insert("sort_by".into(), json!(sb));
    }
    if let Some(lim) = args.get("limit").and_then(Value::as_i64) {
        clean.insert("limit".into(), json!(lim.clamp(1, 30)));
    }
    let sample_count = args
        .get("sample_count")
        .and_then(Value::as_i64)
        .map(|n| n.clamp(1, 6));
    let interval_secs = args
        .get("interval_secs")
        .and_then(Value::as_i64)
        .map(|n| n.clamp(1, 5));
    if let (Some(sc), Some(iv)) = (sample_count, interval_secs)
        && (sc - 1) * iv > 25
    {
        return Err(AppError::BadRequest(
            "Sampling window (sample_count - 1) * interval_secs must not exceed 25s".into(),
        ));
    }
    if let Some(sc) = sample_count {
        clean.insert("sample_count".into(), json!(sc));
    }
    if let Some(iv) = interval_secs {
        clean.insert("interval_secs".into(), json!(iv));
    }
    if let Some(port) = args.get("port").and_then(Value::as_i64) {
        if !(1..=65535).contains(&port) {
            return Err(AppError::BadRequest("port must be 1..65535".into()));
        }
        clean.insert("port".into(), json!(port));
    }
    if let Some(proc_f) = args
        .get("process")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        clean.insert(
            "process".into(),
            json!(validate_safe_ident(proc_f, "process")?),
        );
    }
    if let Some(st) = args.get("state").and_then(Value::as_str) {
        if !matches!(
            st,
            "all" | "established" | "listen" | "time_wait" | "close_wait"
        ) {
            return Err(AppError::BadRequest("Invalid socket state filter".into()));
        }
        clean.insert("state".into(), json!(st));
    }
    if let Some(unit) = args
        .get("unit")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        clean.insert("unit".into(), json!(validate_safe_ident(unit, "unit")?));
    }
    if let Some(prio) = args.get("priority").and_then(Value::as_str) {
        if !matches!(
            prio,
            "emerg" | "alert" | "crit" | "err" | "warning" | "notice" | "info"
        ) {
            return Err(AppError::BadRequest("Invalid priority".into()));
        }
        clean.insert("priority".into(), json!(prio));
    }
    if let Some(sm) = args.get("since_minutes").and_then(Value::as_i64) {
        clean.insert("since_minutes".into(), json!(sm.clamp(5, 1440)));
    }
    if let Some(lines) = args.get("lines").and_then(Value::as_i64) {
        clean.insert("lines".into(), json!(lines.clamp(10, 200)));
    }
    if let Some(ko) = args.get("kernel_only").and_then(Value::as_bool) {
        clean.insert("kernel_only".into(), json!(ko));
    }
    if let Some(v) = args.get("validate").and_then(Value::as_bool) {
        clean.insert("validate".into(), json!(v));
    }

    Ok((profile.to_string(), Value::Object(clean)))
}

/// Runs the fixed remote Python diagnostic script over a multiplexed SSH channel with
/// cooperative cancellation and timeout resource cleanup.
async fn invoke_remote_diagnostic(
    ssh: &ManagedSshSession,
    payload: Value,
    timeout_dur: Duration,
    session_cancel: &CancellationToken,
    task_cancel: &CancellationToken,
) -> AppResult<(Option<u32>, Value)> {
    let (mut channel, _lease) = ssh.open_exec_stream(&PYTHON_DIAG_CMD).await?;
    channel
        .data_bytes(bytes::Bytes::from(payload.to_string()))
        .await
        .map_err(|e| AppError::Ssh(format!("Failed sending diagnostic payload: {e}")))?;
    channel
        .eof()
        .await
        .map_err(|e| AppError::Ssh(format!("Failed closing diagnostic stdin: {e}")))?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code: Option<u32> = None;

    let read_fut = async {
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    if stdout.len() + data.len() <= MAX_REMOTE_OUTPUT_BYTES {
                        stdout.extend_from_slice(&data);
                    }
                }
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    if stderr.len() + data.len() <= 32 * 1024 {
                        stderr.extend_from_slice(&data);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
    };

    tokio::select! {
        _ = session_cancel.cancelled() => {
            let _ = channel.close().await;
            return Err(AppError::Conflict("Diagnostic session closed or expired; probe cancelled".into()));
        }
        _ = task_cancel.cancelled() => {
            let _ = channel.close().await;
            return Err(AppError::Conflict("AI task cancelled; remote diagnostic aborted".into()));
        }
        res = tokio::time::timeout(timeout_dur, read_fut) => {
            if res.is_err() {
                let _ = channel.close().await;
                return Err(AppError::Ssh(format!("SSH diagnostic timed out after {}s", timeout_dur.as_secs())));
            }
        }
    }

    let raw_out = String::from_utf8_lossy(&stdout);
    let redacted_out = redact_sensitive(&raw_out);
    match serde_json::from_str::<Value>(&redacted_out) {
        Ok(parsed) => Ok((exit_code, parsed)),
        Err(_) => {
            let err_text = redact_sensitive(&String::from_utf8_lossy(&stderr));
            Ok((
                exit_code,
                json!({
                    "ok": false,
                    "error_code": "non_json_output",
                    "error": if err_text.trim().is_empty() {
                        "Remote diagnostic returned non-JSON output (ensure python3 is installed on target host)".to_string()
                    } else {
                        err_text.chars().take(400).collect::<String>()
                    },
                    "exit_code": exit_code,
                }),
            ))
        }
    }
}

/// Fetches SQLite historical container memory trend to enrich `docker_memory` and `haproxy_memory`.
async fn fetch_container_history(
    state: &AppState,
    host_id: &str,
    container_name: &str,
    minutes: i64,
) -> Option<Value> {
    let hid = host_id.to_owned();
    let cname = container_name.to_owned();
    let since = (Utc::now() - chrono::Duration::minutes(minutes)).to_rfc3339();

    let rows = state
        .db
        .with_conn(move |c| {
            let mut q = c.prepare(
                "SELECT unixepoch(m.sampled_at), json_extract(j.value,'$.id'), json_extract(j.value,'$.mem_usage')
                 FROM host_metrics m, json_each(m.payload_json,'$.containers') j
                 WHERE m.host_id = ?1 AND m.sampled_at >= ?2
                   AND ?3 IN (json_extract(j.value,'$.name'), json_extract(j.value,'$.id'), json_extract(j.value,'$.short_id'))
                 ORDER BY m.sampled_at DESC LIMIT 2160",
            )?;
            let mut cursor = q.query(params![hid, since, cname])?;
            let mut series: Vec<(f64, f64)> = Vec::new();
            let mut matched_id: Option<String> = None;
            while let Some(r) = cursor.next()? {
                let cid: String = r.get(1)?;
                if matched_id.as_ref().is_some_and(|old| old != &cid) {
                    break;
                }
                matched_id = Some(cid);
                if let Some(raw_mem) = r.get::<_, Option<String>>(2)?
                    && let Some(mib) = raw_mem
                        .split('/')
                        .next()
                        .and_then(crate::api::monitor::parse_docker_size_mib)
                {
                    series.push((r.get::<_, i64>(0)? as f64, mib * 1024.0));
                }
            }
            series.reverse();
            Ok((matched_id, series))
        })
        .await
        .ok()?;

    let (cid, series) = rows;
    if series.is_empty() {
        return Some(json!({
            "available": false,
            "minutes": minutes,
            "sample_count": 0,
            "note": "No historical container memory samples stored yet in host_metrics for this window."
        }));
    }

    let n = series.len();
    let mut vals: Vec<f64> = series.iter().map(|(_, v)| *v).collect();
    vals.sort_by(f64::total_cmp);
    let mean = vals.iter().sum::<f64>() / n as f64;
    let first = series[0].1;
    let last = series[n - 1].1;
    let p95 = vals[(n * 95).div_ceil(100).saturating_sub(1).min(n - 1)];
    let step = n.div_ceil(24).max(1);
    let sampled_points: Vec<Value> = series
        .iter()
        .step_by(step)
        .map(|(t, kib)| json!({ "time": *t as i64, "kib": (*kib * 100.0).round() / 100.0 }))
        .collect();

    Some(json!({
        "available": n >= 2,
        "source": "sqlite_host_metrics",
        "container_id": cid,
        "minutes": minutes,
        "sample_count": n,
        "unit": "KiB",
        "min_kib": (vals[0] * 100.0).round() / 100.0,
        "max_kib": (vals[n - 1] * 100.0).round() / 100.0,
        "mean_kib": (mean * 100.0).round() / 100.0,
        "p95_kib": (p95 * 100.0).round() / 100.0,
        "baseline_kib": (first * 100.0).round() / 100.0,
        "latest_kib": (last * 100.0).round() / 100.0,
        "delta_kib": ((last - first) * 100.0).round() / 100.0,
        "growth_pct": (first > 0.0).then(|| (((last - first) * 10000.0 / first).round()) / 100.0),
        "points": sampled_points,
    }))
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_ssh_tool(
    state: &AppState,
    owner_username: &str,
    ai_session_id: &str,
    host_id: &str,
    host_name: &str,
    tool_name: &str,
    args: &Value,
    task_cancel: &CancellationToken,
) -> ToolExecutionOutcome {
    match tool_name {
        "ssh_session_open" => {
            let ttl_secs = args.get("ttl_secs").and_then(Value::as_u64);
            let purpose = args.get("purpose").and_then(Value::as_str);
            match state
                .diag_sessions
                .open(
                    state,
                    owner_username,
                    host_id,
                    host_name,
                    ai_session_id,
                    ttl_secs,
                    purpose,
                )
                .await
            {
                Ok(snap) => ToolExecutionOutcome {
                    ok: true,
                    preview: format!(
                        "Opened SSH diagnostic session {} on {host_name} (ttl {}s)",
                        &snap.session_id[..8],
                        snap.remaining_secs
                    ),
                    result_json: json!({
                        "ok": true,
                        "session": snap,
                    }),
                    created_proposal: None,
                },
                Err(err) => ToolExecutionOutcome {
                    ok: false,
                    preview: err.to_string(),
                    result_json: json!({ "ok": false, "error": err.to_string() }),
                    created_proposal: None,
                },
            }
        }
        "ssh_session_status" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match state
                .diag_sessions
                .status(state, owner_username, sid, Some(host_id))
                .await
            {
                Ok(list) => {
                    let ssh_st = state.ssh_pool.host_status(host_id).await;
                    ToolExecutionOutcome {
                        ok: true,
                        preview: format!(
                            "{} active diagnostic session(s) on {host_name}",
                            list.len()
                        ),
                        result_json: json!({
                            "ok": true,
                            "host_id": host_id,
                            "host_name": host_name,
                            "ssh_connected": ssh_st.connected,
                            "ssh_active_channels": ssh_st.active_channels,
                            "sessions": list,
                        }),
                        created_proposal: None,
                    }
                }
                Err(err) => ToolExecutionOutcome {
                    ok: false,
                    preview: err.to_string(),
                    result_json: json!({ "ok": false, "error": err.to_string() }),
                    created_proposal: None,
                },
            }
        }
        "ssh_session_close" => {
            let Some(sid) = args
                .get("session_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return ToolExecutionOutcome {
                    ok: false,
                    preview: "Missing session_id".into(),
                    result_json: json!({ "ok": false, "error": "Missing required parameter 'session_id'" }),
                    created_proposal: None,
                };
            };
            match state
                .diag_sessions
                .close(state, owner_username, sid, "closed_by_ai_tool")
                .await
            {
                Ok(snap) => ToolExecutionOutcome {
                    ok: true,
                    preview: format!("Closed diagnostic session {}", &snap.session_id[..8]),
                    result_json: json!({ "ok": true, "session": snap }),
                    created_proposal: None,
                },
                Err(err) => ToolExecutionOutcome {
                    ok: false,
                    preview: err.to_string(),
                    result_json: json!({ "ok": false, "error": err.to_string() }),
                    created_proposal: None,
                },
            }
        }
        "ssh_diagnostic" => {
            exec_ssh_diagnostic(
                state,
                owner_username,
                ai_session_id,
                host_id,
                host_name,
                args,
                task_cancel,
            )
            .await
        }
        "read_shared_terminal" => {
            let tid = args.get("terminal_id").and_then(Value::as_str);
            let tail = args
                .get("tail_lines")
                .and_then(Value::as_u64)
                .unwrap_or(120) as usize;
            match state
                .collab_terminals
                .read_shared_output(owner_username, host_id, tid, tail)
                .await
            {
                Ok(excerpts) => {
                    let count = excerpts.len();
                    let _ = state
                        .db
                        .insert_audit_log(NewAuditLog {
                            category: "ai_collab_terminal".to_string(),
                            host_id: Some(host_id.to_string()),
                            host_name: Some(host_name.to_string()),
                            action: "read_shared_terminal".to_string(),
                            summary: format!(
                                "Read redacted output from {count} shared terminal(s) on {host_name}"
                            ),
                            status: "ok".to_string(),
                            details_json: json!({
                                "owner": owner_username,
                                "terminal_count": count,
                                "tail_lines": tail,
                            })
                            .to_string(),
                        })
                        .await;
                    if excerpts.is_empty() {
                        ToolExecutionOutcome {
                            ok: true,
                            preview: format!("No shared terminals active on {host_name}"),
                            result_json: json!({
                                "ok": true,
                                "host_name": host_name,
                                "shared_terminals": [],
                                "note": "The user has not enabled terminal sharing on any active terminal for this host. Ask the user to click '共享给 AI (只读)' in the SSH terminal status bar if collaborative observation is desired."
                            }),
                            created_proposal: None,
                        }
                    } else {
                        ToolExecutionOutcome {
                            ok: true,
                            preview: format!(
                                "Read {count} shared terminal(s) ({} lines)",
                                excerpts.iter().map(|e| e.returned_lines).sum::<usize>()
                            ),
                            result_json: json!({
                                "ok": true,
                                "host_name": host_name,
                                "shared_terminals": excerpts,
                            }),
                            created_proposal: None,
                        }
                    }
                }
                Err(err) => {
                    let _ = state
                        .db
                        .insert_audit_log(NewAuditLog {
                            category: "ai_collab_terminal".to_string(),
                            host_id: Some(host_id.to_string()),
                            host_name: Some(host_name.to_string()),
                            action: "read_shared_terminal".to_string(),
                            summary: format!("Denied shared terminal read: {err}"),
                            status: "blocked".to_string(),
                            details_json: json!({ "owner": owner_username, "error": err.to_string() })
                                .to_string(),
                        })
                        .await;
                    ToolExecutionOutcome {
                        ok: false,
                        preview: err.to_string(),
                        result_json: json!({ "ok": false, "error": err.to_string() }),
                        created_proposal: None,
                    }
                }
            }
        }
        "terminal_send_input" => {
            let cmd = args.get("command").and_then(Value::as_str).unwrap_or("");
            if cmd.is_empty() {
                return ToolExecutionOutcome {
                    ok: false,
                    preview: "Missing command".into(),
                    result_json: json!({ "ok": false, "error": "Missing required parameter 'command'" }),
                    created_proposal: None,
                };
            }
            let execute = args.get("execute").and_then(Value::as_bool).unwrap_or(true);
            let wait_ms = args
                .get("wait_ms")
                .and_then(Value::as_u64)
                .unwrap_or(900)
                .clamp(200, 4000);
            let target_tid = if let Some(tid) = args
                .get("terminal_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                tid.to_string()
            } else {
                let list = state
                    .collab_terminals
                    .list_for_user(owner_username, Some(host_id))
                    .await;
                let Some(found) = list.into_iter().find(|t| t.control_enabled) else {
                    return ToolExecutionOutcome {
                        ok: false,
                        preview: "未开启 AI 接管终端".into(),
                        result_json: json!({
                            "ok": false,
                            "error": "No terminal on this host has 'AI 接管终端' enabled. Ask the user to turn on AI terminal control in the right-side Terminal AI drawer."
                        }),
                        created_proposal: None,
                    };
                };
                found.terminal_id
            };
            let payload = if cmd == "^C" || cmd.eq_ignore_ascii_case("ctrl+c") {
                "\x03".to_string()
            } else if execute {
                format!("{}\r", cmd.trim_end_matches(['\r', '\n']))
            } else {
                cmd.to_string()
            };
            match state
                .collab_terminals
                .send_input(owner_username, Some(host_id), &target_tid, &payload, true)
                .await
            {
                Ok(meta) => {
                    tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                    let tail = state
                        .collab_terminals
                        .read_owner_tail(owner_username, &target_tid, 80)
                        .await
                        .ok();
                    let short: String = cmd.chars().take(60).collect();
                    ToolExecutionOutcome {
                        ok: true,
                        preview: format!("终端已发送 [{host_name}]: {short}"),
                        result_json: json!({
                            "ok": true,
                            "host_name": host_name,
                            "terminal_id": meta.terminal_id,
                            "command": short,
                            "executed": execute,
                            "screen_tail": tail,
                        }),
                        created_proposal: None,
                    }
                }
                Err(err) => ToolExecutionOutcome {
                    ok: false,
                    preview: err.to_string(),
                    result_json: json!({ "ok": false, "error": err.to_string() }),
                    created_proposal: None,
                },
            }
        }
        other => ToolExecutionOutcome {
            ok: false,
            preview: format!("Unknown SSH tool '{other}'"),
            result_json: json!({ "ok": false, "error": format!("Unknown SSH tool '{other}'") }),
            created_proposal: None,
        },
    }
}

async fn exec_ssh_diagnostic(
    state: &AppState,
    owner_username: &str,
    ai_session_id: &str,
    host_id: &str,
    host_name: &str,
    args: &Value,
    task_cancel: &CancellationToken,
) -> ToolExecutionOutcome {
    let (profile, clean_params) = match validate_profile_params(args) {
        Ok(pair) => pair,
        Err(err) => {
            return ToolExecutionOutcome {
                ok: false,
                preview: err.to_string(),
                result_json: json!({ "ok": false, "error": err.to_string() }),
                created_proposal: None,
            };
        }
    };

    let req_sid = args.get("session_id").and_then(Value::as_str);
    let lease = match state
        .diag_sessions
        .acquire_exec_lease(
            state,
            owner_username,
            host_id,
            host_name,
            ai_session_id,
            req_sid,
        )
        .await
    {
        Ok(l) => l,
        Err(err) => {
            let _ = state
                .db
                .insert_audit_log(NewAuditLog {
                    category: "ai_ssh_diagnostic".to_string(),
                    host_id: Some(host_id.to_string()),
                    host_name: Some(host_name.to_string()),
                    action: format!("ssh_diagnostic:{profile}"),
                    summary: format!("Blocked/failed acquiring diagnostic session: {err}"),
                    status: "blocked".to_string(),
                    details_json: json!({
                        "owner": owner_username,
                        "profile": profile,
                        "session_id": req_sid,
                        "error": err.to_string(),
                    })
                    .to_string(),
                })
                .await;
            return ToolExecutionOutcome {
                ok: false,
                preview: err.to_string(),
                result_json: json!({ "ok": false, "error": err.to_string() }),
                created_proposal: None,
            };
        }
    };

    // Pass any operator-configured target hints (read-only socket/config paths) if configured.
    let target_name = clean_params
        .get("container")
        .and_then(Value::as_str)
        .unwrap_or("@host");
    let configured_target = crate::ai::diagnostics::target(host_id, target_name);
    let target_hint = if configured_target.is_object() {
        configured_target
    } else if profile.starts_with("haproxy_") {
        crate::ai::diagnostics::target(host_id, "HAProxy")
    } else {
        Value::Null
    };

    let payload = json!({
        "profile": profile,
        "params": clean_params,
        "target": target_hint,
    });

    let started = Instant::now();
    let remote_res = invoke_remote_diagnostic(
        &lease.ssh,
        payload,
        Duration::from_secs(DEFAULT_DIAG_TIMEOUT_SECS),
        &lease.cancel,
        task_cancel,
    )
    .await;
    let duration_ms = started.elapsed().as_millis() as u64;

    match remote_res {
        Ok((exit_code, mut parsed)) => {
            let ok = parsed["ok"] == true;
            // Enrich docker_memory / haproxy_memory with SQLite container historical trends.
            if ok && matches!(profile.as_str(), "docker_memory" | "haproxy_memory") {
                let hist_mins = args
                    .get("include_history_minutes")
                    .and_then(Value::as_i64)
                    .unwrap_or(60)
                    .clamp(5, 1440);
                let cname = clean_params
                    .get("container")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| {
                        parsed["data"]["container"]["name"]
                            .as_str()
                            .map(str::to_string)
                    });
                if let Some(cname) = cname
                    && let Some(hist) = fetch_container_history(state, host_id, &cname, hist_mins).await
                    && let Some(data_obj) = parsed["data"].as_object_mut()
                {
                    data_obj.insert("history_trend".into(), hist);
                }
            }

            if let Some(obj) = parsed.as_object_mut() {
                obj.insert("session_id".into(), json!(lease.session_id));
                obj.insert("host_id".into(), json!(host_id));
                obj.insert("host_name".into(), json!(host_name));
                obj.insert("profile".into(), json!(profile));
                obj.insert("exit_code".into(), json!(exit_code));
                obj.insert("duration_ms".into(), json!(duration_ms));
                obj.insert("sampled_at".into(), json!(Utc::now().to_rfc3339()));
            }

            let preview = if ok {
                format!("{profile} on {host_name} ({duration_ms}ms)")
            } else {
                format!(
                    "{profile} failed: {}",
                    parsed["error"]
                        .as_str()
                        .or_else(|| parsed["error_code"].as_str())
                        .unwrap_or("unavailable")
                )
            };

            let _ = state
                .db
                .insert_audit_log(NewAuditLog {
                    category: "ai_ssh_diagnostic".to_string(),
                    host_id: Some(host_id.to_string()),
                    host_name: Some(host_name.to_string()),
                    action: format!("ssh_diagnostic:{profile}"),
                    summary: preview.clone(),
                    status: if ok { "ok" } else { "failed" }.to_string(),
                    details_json: json!({
                        "owner": owner_username,
                        "session_id": lease.session_id,
                        "profile": profile,
                        "params": clean_params,
                        "exit_code": exit_code,
                        "duration_ms": duration_ms,
                    })
                    .to_string(),
                })
                .await;

            ToolExecutionOutcome {
                ok,
                result_json: parsed,
                preview,
                created_proposal: None,
            }
        }
        Err(err) => {
            let _ = state
                .db
                .insert_audit_log(NewAuditLog {
                    category: "ai_ssh_diagnostic".to_string(),
                    host_id: Some(host_id.to_string()),
                    host_name: Some(host_name.to_string()),
                    action: format!("ssh_diagnostic:{profile}"),
                    summary: format!("SSH diagnostic error ({profile}): {err}"),
                    status: "failed".to_string(),
                    details_json: json!({
                        "owner": owner_username,
                        "session_id": lease.session_id,
                        "profile": profile,
                        "duration_ms": duration_ms,
                        "error": err.to_string(),
                    })
                    .to_string(),
                })
                .await;
            ToolExecutionOutcome {
                ok: false,
                result_json: json!({
                    "ok": false,
                    "session_id": lease.session_id,
                    "profile": profile,
                    "duration_ms": duration_ms,
                    "error": err.to_string(),
                }),
                preview: err.to_string(),
                created_proposal: None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_all_14_profiles_and_rejects_injection() {
        assert_eq!(PROFILE_NAMES.len(), 14);
        for p in PROFILE_NAMES {
            let res = validate_profile_params(&json!({ "profile": p }));
            assert!(res.is_ok(), "profile {p} should validate");
        }
        // Reject unknown profile & shell metacharacters in structured params
        assert!(validate_profile_params(&json!({ "profile": "arbitrary_shell" })).is_err());
        assert!(
            validate_profile_params(&json!({
                "profile": "docker_memory",
                "container": "haproxy; rm -rf /"
            }))
            .is_err()
        );
        assert!(
            validate_profile_params(&json!({
                "profile": "system_logs",
                "unit": "nginx && cat /etc/shadow"
            }))
            .is_err()
        );
        assert!(
            validate_profile_params(&json!({
                "profile": "haproxy_memory",
                "sample_count": 6,
                "interval_secs": 5
            }))
            .is_ok()
        );
        assert!(
            validate_profile_params(&json!({
                "profile": "network_connections",
                "port": 70000
            }))
            .is_err()
        );
    }
}
