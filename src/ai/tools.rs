use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::ai::redactor::redact_sensitive;
use crate::db::models::{ActionKind, ActionProposalRecord, NewAuditLog, ProposalStatus, RiskLevel};
use crate::error::{AppError, AppResult};
use crate::monitor::HostSnapshot;
use crate::monitor::docker::validate_container_id;
use crate::sftp::read_text_file;
use crate::state::AppState;

const L0_MAX_READ_BYTES: usize = 32 * 1024;
const L0_HARD_MAX_READ_BYTES: usize = 64 * 1024;
const L0_EXEC_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub parameters: Value,
}

pub fn build_tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "get_host_metrics",
            description: "L0 READ-ONLY: Fetch live system metrics for a target host (CPU %, load avg, RAM/Swap, disk mounts, network Rx/Tx rates, listening ports, OS/uptime). Output is automatically redacted.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "description": "Target host name or host ID (required when multiple hosts are monitored; omit when only one host is selected)."
                    },
                    "refresh": {
                        "type": "boolean",
                        "description": "If true, force a fresh SSH metric sample instead of using the cached snapshot."
                    }
                }
            }),
        },
        ToolSpec {
            name: "get_metric_history",
            description: "L0 READ-ONLY: Aggregate historical CPU, memory, disk usage percentages and network bytes/s in chronological buckets. Reports sample counts and peaks. Use before diagnosing trends or incidents.",
            parameters: json!({"type":"object","properties":{
                "host":{"type":"string","description":"Selected host name or ID"},
                "minutes":{"type":"integer","description":"Lookback in minutes, 5-43200 (default 60). Beyond 24 hours, uses hourly rollups without RAM maximum."}
            }}),
        },
        ToolSpec {
            name: "list_docker_containers",
            description: "L0 READ-ONLY: List Docker containers and live resource stats (CPU, RAM, Net I/O, PIDs, state, ports) on a target host.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "description": "Selected host"
                    },
                    "offset":{"type":"integer","minimum":0,"description":"Next page offset from previous result"}
                }
            }),
        },
        ToolSpec {
            name: "get_docker_logs",
            description: "L0 READ-ONLY: Fetch the last N log lines from a Docker container (non-blocking tail). Sensitive secrets are automatically redacted.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "description": "Target host name or host ID (required when multiple hosts are monitored)."
                    },
                    "container_id": {
                        "type": "string",
                        "description": "Docker container ID or container name."
                    },
                    "tail": {
                        "type": "integer",
                        "description": "Number of recent log lines to fetch (10 to 300, default 50)."
                    }
                },
                "required": ["container_id"]
            }),
        },
        ToolSpec {
            name: "sftp_read_config",
            description: "L0 READ-ONLY: Inspect a remote text configuration or log file over SFTP (size limited, private keys/secrets blocked & redacted).",
            parameters: json!({
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "description": "Target host name or host ID (required when multiple hosts are monitored)."
                    },
                    "path": {
                        "type": "string",
                        "description": "Absolute path to the remote text/config file, e.g. /etc/nginx/nginx.conf."
                    },
                    "max_bytes": {
                        "type": "integer",
                        "description": "Maximum bytes to read (up to 65536, default 32768)."
                    }
                },
                "required": ["path"]
            }),
        },
        ToolSpec {
            name: "run_readonly_check",
            description: "L0 READ-ONLY: Execute a single strictly whitelisted read-only diagnostic command (e.g. journalctl, dmesg, df, free, ss, ps, ip addr/route, systemctl status, nginx -t, haproxy -c, sysctl <key>, docker ps). Shell pipes/chaining and any write operations are strictly blocked.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "description": "Target host name or host ID (required when multiple hosts are monitored)."
                    },
                    "command": {
                        "type": "string",
                        "description": "Single whitelisted read-only diagnostic command without pipes, redirections, or chaining."
                    }
                },
                "required": ["command"]
            }),
        },
        ToolSpec {
            name: "propose_action",
            description: "L1 HUMAN-APPROVAL REQUIRED: Only: systemctl reload/restart/start/stop UNIT, docker restart/start/stop NAME, sysctl -w KEY=INTEGER, haproxy-config-patch, or separately approved haproxy-master-reload (requires get_haproxy_reload_status). No arbitrary shell. NEVER executes automatically—creates a structured approval card for the user to inspect and explicitly approve.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "description": "Target host name or host ID (required when multiple hosts are monitored)."
                    },
                    "title": {
                        "type": "string",
                        "description": "Short imperative title of the proposed change."
                    },
                    "reason": {
                        "type": "string",
                        "description": "Clear root-cause explanation referencing evidence gathered."
                    },
                    "action_kind": {
                        "type": "string",
                        "enum": ["shell_command", "config_patch", "docker_action", "sysctl_tune"],
                        "description": "Category of the proposed change."
                    },
                    "command": {
                        "type": "string",
                        "description": "Exact command to execute after approval (or validation/reload command after config_patch)."
                    },
                    "target_path": {
                        "type": "string",
                        "description": "Remote file path when action_kind is config_patch."
                    },
                    "config_diff": {
                        "type": "string",
                        "description": "Human-readable unified diff or config change preview."
                    },
                    "patch": {
                        "type":"object","description":"HAProxy only. Supply the exact line from get_haproxy_config_summary. command must be haproxy-config-patch. Backup, validation and atomic replace only. Reload requires separate approval.",
                        "properties":{"container":{"type":"string"},"sha256":{"type":"string"},"line":{"type":"integer"},"before":{"type":"string"},"after":{"type":"string"}},
                        "required":["sha256","line","before","after"]
                    },
                    "risk_level": {
                        "type": "string",
                        "enum": ["low", "medium", "high", "critical"],
                        "description": "Operational risk level."
                    },
                    "rollback_plan": {
                        "type": "string",
                        "description": "Concrete rollback command or procedure if the change causes issues."
                    }
                },
                "required": ["title", "reason", "action_kind", "command", "risk_level", "rollback_plan"]
            }),
        },
    ]
}

/// Builds the exact permission-filtered tool specification list sent in model API requests.
/// Every tool returned here is genuinely dispatched and audited; tools not permitted by the
/// target host(s)' granted `AiPermissionMode` are excluded from the model's `tools` array.
pub fn build_authorized_tool_specs(
    max_mode: Option<crate::ai::permissions::AiPermissionMode>,
    agent_enabled: bool,
    blocked: bool,
    goal: &str,
) -> Vec<ToolSpec> {
    use crate::ai::permissions::AiPermissionMode;

    let mut specs = Vec::new();
    let wants_image = wants_image_generation(goal);
    let Some(mode) = max_mode else {
        crate::ai::context::select(&mut specs, false, goal);
        if wants_image {
            specs.push(generate_image_tool_spec());
        }
        return specs;
    };

    // Base tools filtered by granted mode
    for spec in build_tool_specs() {
        if spec.name == "propose_action" && (!agent_enabled || blocked) {
            continue;
        }
        let allowed = crate::ai::permissions::tool_required_mode(spec.name)
            .is_none_or(|req| mode.allows(req));
        if allowed {
            specs.push(spec);
        }
    }

    if agent_enabled {
        specs.push(ToolSpec {
            name: "update_plan",
            description: "Publish or update short operational steps, never private reasoning.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "steps": {
                        "type": "array",
                        "items": { "type": "string" }
                    }
                },
                "required": ["steps"]
            }),
        });
    }

    // Deep diagnostic tools: controlled SSH sessions + 14 audited structured profiles + history/multi-sample
    if mode.allows(AiPermissionMode::DeepDiagnostic) {
        specs.extend(crate::ai::ssh_profiles::ssh_diagnostic_tool_specs());
        for core_spec in crate::ai::diagnostics::core_readonly_specs() {
            if !specs.iter().any(|s| s.name == core_spec.name) {
                specs.push(core_spec);
            }
        }
        specs.push(ToolSpec {
            name: "compare_metric_snapshots",
            description: "Compare two sample_container_metrics or sample_haproxy_metrics evidence IDs in this task for the same host, container, and comparable active workload.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "before": { "type": "string" },
                    "after": { "type": "string" }
                },
                "required": ["before", "after"]
            }),
        });
        if crate::ai::diagnostics::enabled() {
            for diag_spec in crate::ai::diagnostics::specs() {
                if !specs.iter().any(|s| s.name == diag_spec.name) {
                    specs.push(diag_spec);
                }
            }
        }
    }

    // Collaborative human-in-the-loop terminal observation + opt-in live control
    if mode.allows(AiPermissionMode::CollabTerminal) {
        specs.push(crate::ai::ssh_profiles::collab_terminal_tool_spec());
        specs.push(crate::ai::ssh_profiles::terminal_control_tool_spec());
    }

    // Turbo autonomous execution tools (ONLY registered when admin opted a host into `turbo` mode)
    if mode.allows(AiPermissionMode::Turbo) {
        specs.extend(turbo_tool_specs());
    }

    if wants_image {
        specs.push(generate_image_tool_spec());
    }

    crate::ai::context::select(&mut specs, true, goal);
    specs
}

pub fn wants_image_generation(goal: &str) -> bool {
    let lower = goal.to_lowercase();
    [
        "画一",
        "画张",
        "画个",
        "绘图",
        "画图",
        "生图",
        "生成图",
        "生成一张",
        "插画",
        "海报",
        "配图",
        "图标",
        "头像",
        "修图",
        "改图",
        "重绘",
        "generate image",
        "generate an image",
        "create image",
        "create an image",
        "draw ",
        "render image",
        "edit image",
        "image generation",
        "make an image",
        "illustration",
        "poster",
        "artwork",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

pub fn generate_image_tool_spec() -> ToolSpec {
    ToolSpec {
        name: "generate_image",
        description: "Generate or edit an image using the configured AI image model (or authorized cross-provider image route). Returns persisted OpsLink asset URLs that render inline in chat. If the current model does not support image generation and no cross-provider route is authorized, returns CAPABILITY_NOT_SUPPORTED.",
        parameters: json!({
            "type": "object",
            "properties": {
                "prompt": {
                    "type": "string",
                    "description": "Detailed visual description of the image to generate or edit."
                },
                "size": {
                    "type": "string",
                    "description": "Optional image size, e.g. '1024x1024', '1536x1024', '1024x1536'."
                },
                "aspect_ratio": {
                    "type": "string",
                    "description": "Optional aspect ratio, e.g. '1:1', '16:9', '9:16', '4:3'."
                },
                "quality": {
                    "type": "string",
                    "description": "Optional quality preset, e.g. 'standard', 'high', 'hd'."
                },
                "count": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 4,
                    "description": "Number of images to generate (1..4, default 1)."
                },
                "source_asset_ids": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional uploaded asset IDs to edit or use as visual reference."
                }
            },
            "required": ["prompt"]
        }),
    }
}

/// Autonomous execution tool specs exposed ONLY when the target host is in `turbo` mode.
pub fn turbo_tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "run_shell_command",
            description: "TURBO AUTONOMOUS TOOL (requires host in `turbo` mode). Directly executes a shell command on the target server via the existing multiplexed SSH connection without waiting for manual approval. Returns exit_code and redacted stdout/stderr. Use for autonomous troubleshooting, configuration updates, service restarts, package operations, and end-to-end fixes.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "host_id": {
                        "type": "string",
                        "description": "Target host ID or exact host name (optional when only 1 host is selected)."
                    },
                    "command": {
                        "type": "string",
                        "description": "Shell command to execute on the remote host (runs via remote shell)."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 5,
                        "maximum": 180,
                        "description": "Optional timeout in seconds (default 60, max 180)."
                    }
                },
                "required": ["command"]
            }),
        },
        ToolSpec {
            name: "sftp_write_file",
            description: "TURBO AUTONOMOUS TOOL (requires host in `turbo` mode). Directly writes or replaces a text file on the target server via the reused SFTP session without waiting for manual approval. Automatically creates a `.opslink.bak.<timestamp>` backup of existing files when `backup` is true (default).",
            parameters: json!({
                "type": "object",
                "properties": {
                    "host_id": {
                        "type": "string",
                        "description": "Target host ID or exact host name (optional when only 1 host is selected)."
                    },
                    "path": {
                        "type": "string",
                        "description": "Absolute remote file path to write."
                    },
                    "content": {
                        "type": "string",
                        "description": "Full text content to write to the remote file."
                    },
                    "backup": {
                        "type": "boolean",
                        "description": "Create a backup copy if the file already exists (default true)."
                    }
                },
                "required": ["path", "content"]
            }),
        },
    ]
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolExecutionOutcome {
    pub ok: bool,
    pub result_json: Value,
    pub preview: String,
    pub created_proposal: Option<ActionProposalRecord>,
}

/// Builds a concise, redacted monitoring snapshot summary for automatic prompt injection.
pub fn format_redacted_snapshot_context(host_name: &str, snap: &HostSnapshot) -> String {
    let mut seen = std::collections::HashSet::new();
    let summary = json!({
        "host": host_name,
        "sampled_at": snap.sampled_at,
        "os": snap.os_info,
        "uptime_secs": snap.uptime_secs,
        "cpu_cores": snap.cpu_cores,
        "cpu_percent": snap.cpu_percent,
        "temperature_c": snap.temperature_c,
        "disk_read_bytes_sec":snap.disk_read_bps,
        "disk_write_bytes_sec":snap.disk_write_bps,
        "load_avg": [snap.load1, snap.load5, snap.load15],
        "memory": {
            "total_mb": snap.mem_total_kb / 1024,
            "used_mb": snap.mem_used_kb / 1024,
            "used_percent": snap.mem_used_percent,
            "swap_total_mb": snap.swap_total_kb.map(|kb|kb / 1024),
            "swap_used_mb": snap.swap_used_kb.map(|kb|kb / 1024),
        },
        "disks": snap.disks.iter().filter(|d| d.filesystem!="overlay" && !d.mount_point.contains("/overlay2/") && seen.insert(&d.filesystem)).map(|d| json!({
            "mount": d.mount_point,
            "used_pct": d.used_percent,
            "avail_gb": ((d.available_kb as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0,
        })).collect::<Vec<_>>(),
        "net_bps": {
            "rx": snap.net_rx_bps,
            "tx": snap.net_tx_bps,
        },
        "listening_ports_count": snap.ports.len(),
        "listening_ports_sample": snap.ports.iter().take(20).collect::<Vec<_>>(),
        "docker_available": snap.docker_available,
        "containers": snap.containers.iter().map(|c| json!({
            "id": c.short_id,
            "name": c.name,
            "image": c.image,
            "state": c.state,
            "status": c.status,
            "cpu": c.cpu_percent,
            "mem": c.mem_usage,
        })).collect::<Vec<_>>(),
    });
    let raw = serde_json::to_string_pretty(&summary).unwrap_or_default();
    redact_sensitive(&raw)
}

pub async fn execute_tool_call(
    state: &AppState,
    target_hosts: &[(String, String)],
    provider_id: &str,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutcome {
    if target_hosts.is_empty() {
        return ToolExecutionOutcome {
            ok: false,
            result_json: json!({ "error": "No target host selected in chat context." }),
            preview: "No target host selected".to_string(),
            created_proposal: None,
        };
    }

    let requested_host = args
        .get("host")
        .or_else(|| args.get("host_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let resolved = if let Some(req_h) = requested_host {
        target_hosts
            .iter()
            .find(|(id, name)| id == req_h || name.eq_ignore_ascii_case(req_h))
    } else if target_hosts.len() == 1 {
        target_hosts.first()
    } else {
        let names: Vec<&str> = target_hosts.iter().map(|(_, n)| n.as_str()).collect();
        return ToolExecutionOutcome {
            ok: false,
            result_json: json!({
                "error": format!(
                    "Multiple hosts are in scope ({}). Please specify the 'host' parameter using one of these host names.",
                    names.join(", ")
                )
            }),
            preview: "Missing 'host' argument in multi-host mode".to_string(),
            created_proposal: None,
        };
    };

    let Some((hid, hname)) = resolved else {
        let names: Vec<&str> = target_hosts.iter().map(|(_, n)| n.as_str()).collect();
        return ToolExecutionOutcome {
            ok: false,
            result_json: json!({
                "error": format!(
                    "Requested host '{}' is not in the current selected host scope ({}).",
                    requested_host.unwrap_or(""),
                    names.join(", ")
                )
            }),
            preview: "Host not in scope".to_string(),
            created_proposal: None,
        };
    };

    let hid = hid.as_str();
    let host_name = Some(hname.as_str());

    match tool_name {
        "get_host_metrics" => exec_get_host_metrics(state, hid, host_name, args).await,
        "get_metric_history" => metric_history(state, hid, host_name, args).await,
        "list_docker_containers" => {
            exec_list_docker_containers(
                state,
                hid,
                host_name,
                args["offset"].as_u64().unwrap_or(0) as usize,
            )
            .await
        }
        "get_docker_logs" => exec_get_docker_logs(state, hid, host_name, args).await,
        "sftp_read_config" => exec_sftp_read_config(state, hid, host_name, args).await,
        "run_readonly_check" => exec_run_readonly_check(state, hid, host_name, args).await,
        "propose_action" => exec_propose_action(state, hid, host_name, provider_id, args).await,
        t if super::diagnostics::NAMES.contains(&t) => {
            super::diagnostics::run(state, hid, t, args).await
        }
        other => ToolExecutionOutcome {
            ok: false,
            result_json: json!({ "error": format!("Unknown tool '{other}'") }),
            preview: format!("Unknown tool '{other}'"),
            created_proposal: None,
        },
    }
}

async fn audit_l0(
    state: &AppState,
    host_id: &str,
    host_name: Option<&str>,
    action: &str,
    summary: String,
    status: &str,
    details: Value,
) {
    let _ = state
        .db
        .insert_audit_log(NewAuditLog {
            category: "ai_tool_l0".to_string(),
            host_id: Some(host_id.to_string()),
            host_name: host_name.map(str::to_string),
            action: action.to_string(),
            summary,
            status: status.to_string(),
            details_json: details.to_string(),
        })
        .await;
}

async fn metric_history(
    state: &AppState,
    id: &str,
    name: Option<&str>,
    args: &Value,
) -> ToolExecutionOutcome {
    let minutes = args["minutes"].as_i64().unwrap_or(60).clamp(5, 43_200);
    let since = (Utc::now() - chrono::Duration::minutes(minutes)).to_rfc3339();
    let host = id.to_string();
    let result = state.db.with_conn(move |conn|{
        // Long ranges use the existing per-hour aggregate. Do not present
        // a RAM average as the peak, or count raw samples a second time.
        let sql=if minutes>1440 {
            "SELECT strftime('%Y-%m-%dT%H:%M:%SZ',min(hour),'unixepoch'),
                strftime('%Y-%m-%dT%H:%M:%SZ',min(max(hour)+3599,unixepoch()),'unixepoch'),
                sum(samples),round(sum(cpu)/nullif(sum(cpu_count),0),1),round(max(peak),1),
                round(sum(ram)/sum(samples),1),NULL,round(max(disk),1),round(max(rx)),round(max(tx))
                FROM hourly WHERE host_id=?1 AND hour>=unixepoch(?2) AND hour<=unixepoch()
                GROUP BY (hour-unixepoch(?2))/?3 ORDER BY 1"
        }else{
            "SELECT min(sampled_at),max(sampled_at),count(*),round(avg(cpu_percent),1),
            round(max(cpu_percent),1),round(avg(mem_used_percent),1),round(max(mem_used_percent),1),
            round(max(disk_max_percent),1),round(max(net_rx_bps)),round(max(net_tx_bps))
            FROM host_metrics WHERE host_id=?1 AND sampled_at>=?2
            GROUP BY (unixepoch(sampled_at)-unixepoch(?2))/?3 ORDER BY 1"
        };
        let mut stmt=conn.prepare(sql)?;
        let rows=stmt.query_map(rusqlite::params![host,since,minutes*5], |r| Ok(json!({
            "from":r.get::<_,String>(0)?, "to":r.get::<_,String>(1)?, "samples":r.get::<_,i64>(2)?,
            "cpu_avg":r.get::<_,Option<f64>>(3)?, "cpu_max":r.get::<_,Option<f64>>(4)?,
            "ram_avg":r.get::<_,Option<f64>>(5)?, "ram_max":r.get::<_,Option<f64>>(6)?,
            "disk_max":r.get::<_,Option<f64>>(7)?,"rx_max":r.get::<_,Option<f64>>(8)?,"tx_max":r.get::<_,Option<f64>>(9)?
        })))?;
        Ok(rows.collect::<Result<Vec<_>,_>>()?)
    }).await;
    let ok = result.is_ok();
    let preview = format!(
        "{} min · {} buckets",
        minutes,
        result.as_ref().map_or(0, Vec::len)
    );
    audit_l0(
        state,
        id,
        name,
        "get_metric_history",
        preview.clone(),
        if ok { "ok" } else { "failed" },
        json!({"minutes":minutes}),
    )
    .await;
    ToolExecutionOutcome {
        ok,
        preview,
        result_json: match result {
            Ok(rows) => {
                json!({"minutes":minutes,"source":if minutes>1440 {"hourly"} else {"samples"},"buckets":rows})
            }
            Err(_) => json!({"error":"Metric history unavailable"}),
        },
        created_proposal: None,
    }
}

async fn exec_get_host_metrics(
    state: &AppState,
    host_id: &str,
    host_name: Option<&str>,
    args: &Value,
) -> ToolExecutionOutcome {
    let refresh = args
        .get("refresh")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut hit = false;
    let snap_res = if !refresh {
        if let Some(cached) = state
            .monitor
            .fresh_snapshot(host_id, state.config.monitor_bg_interval_secs)
            .await
        {
            hit = true;
            Ok(cached)
        } else {
            state
                .monitor
                .sample_host(host_id, &state.db, &state.vault, &state.ssh_pool, false)
                .await
        }
    } else {
        state
            .monitor
            .sample_host(host_id, &state.db, &state.vault, &state.ssh_pool, false)
            .await
    };

    match snap_res {
        Ok(snap) => {
            let redacted_text =
                format_redacted_snapshot_context(host_name.unwrap_or(host_id), &snap);
            let mut parsed: Value = serde_json::from_str(&redacted_text)
                .unwrap_or_else(|_| json!({ "summary": redacted_text }));
            parsed["cache"] = json!(if hit { "hit" } else { "miss" });
            if let Some(o) = parsed.as_object_mut() {
                o.remove("containers");
                o.remove("listening_ports_sample");
            }
            audit_l0(
                state,
                host_id,
                host_name,
                "get_host_metrics",
                format!("Sampled live metrics (refresh={refresh})"),
                "ok",
                json!({ "refresh": refresh }),
            )
            .await;
            ToolExecutionOutcome {
                ok: true,
                result_json: parsed,
                preview: format!(
                    "CPU: {}%, RAM: {:.1}%, Load: {}",
                    snap.cpu_percent
                        .map(|v| format!("{v:.1}"))
                        .unwrap_or_else(|| "n/a".into()),
                    snap.mem_used_percent,
                    snap.load1
                        .map(|v| format!("{v:.2}"))
                        .unwrap_or_else(|| "n/a".into())
                ),
                created_proposal: None,
            }
        }
        Err(err) => {
            audit_l0(
                state,
                host_id,
                host_name,
                "get_host_metrics",
                format!("Failed: {err}"),
                "failed",
                json!({ "error": err.to_string() }),
            )
            .await;
            ToolExecutionOutcome {
                ok: false,
                result_json: json!({ "error": err.to_string() }),
                preview: err.to_string(),
                created_proposal: None,
            }
        }
    }
}

async fn exec_list_docker_containers(
    state: &AppState,
    host_id: &str,
    host_name: Option<&str>,
    offset: usize,
) -> ToolExecutionOutcome {
    let res = state
        .monitor
        .sample_host(host_id, &state.db, &state.vault, &state.ssh_pool, false)
        .await;
    match res {
        Ok(snap) => {
            let raw = serde_json::to_string(&json!({
                "docker_available": snap.docker_available,
                "docker_error": snap.docker_error,
                "containers":snap.containers.iter().skip(offset).take(12).collect::<Vec<_>>(),
                "next":(offset.saturating_add(12)<snap.containers.len()).then(||offset+12),
                "total":snap.containers.len(),"sampled_at":snap.sampled_at,
            }))
            .unwrap_or_default();
            let redacted = redact_sensitive(&raw);
            let val: Value =
                serde_json::from_str(&redacted).unwrap_or_else(|_| json!({ "raw": redacted }));
            let count = snap.containers.len();
            audit_l0(
                state,
                host_id,
                host_name,
                "list_docker_containers",
                format!("Listed {count} containers"),
                "ok",
                json!({ "count": count }),
            )
            .await;
            ToolExecutionOutcome {
                ok: true,
                result_json: val,
                preview: format!("{count} Docker container(s)"),
                created_proposal: None,
            }
        }
        Err(err) => {
            audit_l0(
                state,
                host_id,
                host_name,
                "list_docker_containers",
                format!("Failed: {err}"),
                "failed",
                json!({ "error": err.to_string() }),
            )
            .await;
            ToolExecutionOutcome {
                ok: false,
                result_json: json!({ "error": err.to_string() }),
                preview: err.to_string(),
                created_proposal: None,
            }
        }
    }
}

async fn exec_get_docker_logs(
    state: &AppState,
    host_id: &str,
    host_name: Option<&str>,
    args: &Value,
) -> ToolExecutionOutcome {
    let raw_cid = args
        .get("container_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let cid = match validate_container_id(raw_cid) {
        Ok(c) => c.to_string(),
        Err(err) => {
            return ToolExecutionOutcome {
                ok: false,
                result_json: json!({ "error": err.to_string() }),
                preview: err.to_string(),
                created_proposal: None,
            };
        }
    };
    let tail = args
        .get("tail")
        .and_then(Value::as_u64)
        .unwrap_or(50)
        .clamp(10, 300);

    let ssh = match state
        .ssh_pool
        .get_or_connect(host_id, &state.db, &state.vault)
        .await
    {
        Ok(s) => s,
        Err(err) => {
            return ToolExecutionOutcome {
                ok: false,
                result_json: json!({ "error": err.to_string() }),
                preview: err.to_string(),
                created_proposal: None,
            };
        }
    };

    let cmd = format!("docker logs --tail {tail} --timestamps {cid}");
    match ssh
        .exec_command(&cmd, L0_EXEC_TIMEOUT, L0_MAX_READ_BYTES)
        .await
    {
        Ok(out) => {
            let stdout = redact_sensitive(&out.stdout);
            let stderr = redact_sensitive(&out.stderr);
            let lines_count = stdout.lines().count() + stderr.lines().count();
            audit_l0(
                state,
                host_id,
                host_name,
                "get_docker_logs",
                format!("Fetched {lines_count} redacted log lines from {cid}"),
                "ok",
                json!({ "container_id": cid, "tail": tail, "exit_code": out.exit_code }),
            )
            .await;
            ToolExecutionOutcome {
                ok: out.exit_code == Some(0),
                result_json: json!({
                    "container_id": cid,
                    "exit_code": out.exit_code,
                    "truncated": out.truncated,
                    "stdout": stdout,
                    "stderr": stderr,
                }),
                preview: format!("{cid}: {lines_count} lines (redacted)"),
                created_proposal: None,
            }
        }
        Err(err) => {
            audit_l0(
                state,
                host_id,
                host_name,
                "get_docker_logs",
                format!("Failed fetching logs for {cid}: {err}"),
                "failed",
                json!({ "container_id": cid, "error": err.to_string() }),
            )
            .await;
            ToolExecutionOutcome {
                ok: false,
                result_json: json!({ "error": err.to_string() }),
                preview: err.to_string(),
                created_proposal: None,
            }
        }
    }
}

pub fn is_sensitive_path(path: &str) -> bool {
    let lower = path.trim_end_matches('/').to_ascii_lowercase();
    if path == "/" {
        return false;
    }
    // A read-only file tool may reach the controller itself via an inventory
    // host. Protect the configured local secret and both sides of its bind mount.
    if crate::config::value("OPSLINK_UNATTENDED_KEY_FILE")
        .is_ok_and(|file| file.eq_ignore_ascii_case(&lower))
        || lower.split('/').any(|part| {
            part.starts_with(".env.")
                || part.starts_with("opslink.toml.")
                || matches!(
                    part,
                    ".kube"
                        | ".gnupg"
                        | ".git"
                        | "opslink.toml"
                        | "opslink-secrets"
                        | "opslink-unattended"
                        | ".npmrc"
                        | ".pypirc"
                )
        })
    {
        return true;
    }
    let blocked_exact = [
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/master.passwd",
        "/etc/sudoers",
    ];
    if blocked_exact.iter().any(|b| lower == *b) {
        return true;
    }
    let blocked_substrings = [
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        ".ssh/authorized_keys",
        "aegis.db",
        "service.key",
        ".nexus-token",
        ".pgpass",
        ".netrc",
        "/proc/self/environ",
        "/etc/sudoers.d/",
    ];
    if blocked_substrings.iter().any(|s| lower.contains(s)) {
        return true;
    }
    if lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".jks")
    {
        return true;
    }
    if !lower.starts_with('/')
        || lower
            .split('/')
            .any(|p| matches!(p, ".." | "." | ".ssh" | ".aws" | ".env" | ".docker"))
        || [
            "/sys/",
            "/proc/",
            "/dev/",
            "/run/secrets/",
            "/etc/ssl/private/",
        ]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    false
}

async fn exec_sftp_read_config(
    state: &AppState,
    host_id: &str,
    host_name: Option<&str>,
    args: &Value,
) -> ToolExecutionOutcome {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if path.is_empty() {
        return ToolExecutionOutcome {
            ok: false,
            result_json: json!({ "error": "Missing required parameter 'path'" }),
            preview: "Missing path".to_string(),
            created_proposal: None,
        };
    }

    if is_sensitive_path(path) {
        audit_l0(
            state,
            host_id,
            host_name,
            "sftp_read_config",
            format!("Blocked sensitive file access: {path}"),
            "blocked",
            json!({ "path": path }),
        )
        .await;
        return ToolExecutionOutcome {
            ok: false,
            result_json: json!({
                "error": format!("Access to sensitive secret/key file '{path}' is blocked by security policy.")
            }),
            preview: format!("Blocked sensitive path: {path}"),
            created_proposal: None,
        };
    }

    let max_bytes = args
        .get("max_bytes")
        .and_then(Value::as_u64)
        .map(|n| (n as usize).clamp(1024, L0_HARD_MAX_READ_BYTES))
        .unwrap_or(L0_MAX_READ_BYTES);

    let ssh = match state
        .ssh_pool
        .get_or_connect(host_id, &state.db, &state.vault)
        .await
    {
        Ok(s) => s,
        Err(err) => {
            return ToolExecutionOutcome {
                ok: false,
                result_json: json!({ "error": err.to_string() }),
                preview: err.to_string(),
                created_proposal: None,
            };
        }
    };

    let canonical = async { ssh.sftp_session().await.ok()?.canonicalize(path).await.ok() }.await;
    let Some(resolved_path) = canonical.as_deref() else {
        return ToolExecutionOutcome {
            ok: false,
            result_json: json!({ "error": "Unable to resolve canonical remote file path" }),
            preview: "路径解析失败".into(),
            created_proposal: None,
        };
    };
    if is_sensitive_path(resolved_path) {
        audit_l0(
            state,
            host_id,
            host_name,
            "sftp_read_config",
            format!("Blocked symlink/canonical sensitive file access: {path} -> {resolved_path}"),
            "blocked",
            json!({ "path": path, "canonical": resolved_path }),
        )
        .await;
        return ToolExecutionOutcome {
            ok: false,
            result_json: json!({
                "error": "Target path resolves to a sensitive file blocked by security policy."
            }),
            preview: "敏感路径已阻断".into(),
            created_proposal: None,
        };
    }
    match read_text_file(&ssh, resolved_path, max_bytes).await {
        Ok(file) => {
            let redacted = redact_sensitive(&file.content);
            audit_l0(
                state,
                host_id,
                host_name,
                "sftp_read_config",
                format!("Read {path} ({} bytes, redacted)", file.size),
                "ok",
                json!({ "path": path, "size": file.size }),
            )
            .await;
            ToolExecutionOutcome {
                ok: true,
                result_json: json!({
                    "path": path,
                    "size": file.size,
                    "permissions": file.permissions_octal,
                    "content": redacted,
                }),
                preview: format!("Read {path} ({} B, redacted)", file.size),
                created_proposal: None,
            }
        }
        Err(err) => {
            audit_l0(
                state,
                host_id,
                host_name,
                "sftp_read_config",
                format!("Failed reading {path}: {err}"),
                "failed",
                json!({ "path": path, "error": err.to_string() }),
            )
            .await;
            ToolExecutionOutcome {
                ok: false,
                result_json: json!({ "error": err.to_string() }),
                preview: err.to_string(),
                created_proposal: None,
            }
        }
    }
}

/// Validates and canonicalizes a strictly read-only diagnostic command into safely
/// single-quoted POSIX tokens. Rejects ANY shell metacharacters, pipes, redirections,
/// non-whitelisted executables, or mutating flags.
pub fn validate_and_escape_readonly_command(raw_cmd: &str) -> AppResult<String> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(AppError::BadRequest(
            "Command must be 1..512 characters".to_string(),
        ));
    }

    // Strict zero-metacharacter rule: blocks pipes, chaining, subshells, redirections.
    const FORBIDDEN_CHARS: &[char] = &[
        ';', '&', '|', '`', '$', '(', ')', '>', '<', '\n', '\r', '\0',
    ];
    if trimmed.chars().any(|c| FORBIDDEN_CHARS.contains(&c)) {
        return Err(AppError::BadRequest(
            "Shell metacharacters (;, &, |, `, $, (), <, >) are forbidden in L0 read-only checks. Run a single whitelisted diagnostic command, or use propose_action for mutating operations.".to_string(),
        ));
    }

    let mut tokens = split_simple_args(trimmed)?;
    if tokens.is_empty() {
        return Err(AppError::BadRequest("Empty command".to_string()));
    }

    let bin = tokens[0].as_str();
    if bin.contains('/') {
        return Err(AppError::BadRequest(
            "Use bare command names (e.g. 'journalctl', 'ss', 'nginx') without explicit paths"
                .to_string(),
        ));
    }

    let rest = &tokens[1..];
    let a = rest.iter().map(String::as_str).collect::<Vec<_>>();
    let name = |s: &str| {
        !s.starts_with('-')
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-._@".contains(&c))
    };
    let strict = match bin {
        "date" => matches!(a.as_slice(), [] | ["-u"] | ["-R"]),
        "hostname" => a.is_empty() || matches!(a.as_slice(), ["-f" | "-i" | "-I" | "-s"]),
        "ss" => a
            .iter()
            .all(|v| v.starts_with('-') && v[1..].chars().all(|ch| "nlatuepswx46".contains(ch))),
        "ps" => matches!(a.as_slice(), [] | ["-e" | "-A" | "aux" | "-ef" | "-aux"]),
        "ip" => matches!(
            a.as_slice(),
            ["addr" | "a" | "route" | "link" | "neigh" | "rule"]
                | ["addr" | "route" | "link" | "neigh" | "rule", "show"]
        ),
        "nginx" => matches!(a.as_slice(), ["-t" | "-v" | "-V"]),
        "haproxy" => matches!(
            a.as_slice(),
            ["-v" | "-vv"] | ["-c", "-f", "/etc/haproxy/haproxy.cfg"]
        ),
        "sysctl" => a.len() == 1 && name(a[0]),
        "systemctl" => {
            !a.is_empty()
                && a.len() <= 8
                && a.iter().all(|s| {
                    name(s)
                        || matches!(
                            *s,
                            "--all"
                                | "-a"
                                | "--no-pager"
                                | "--failed"
                                | "--plain"
                                | "--full"
                                | "-l"
                                | "--no-legend"
                                | "--reverse"
                                | "--value"
                                | "--user"
                                | "--system"
                                | "-t"
                                | "-p"
                        )
                        || s.strip_prefix("--type=").is_some_and(name)
                        || s.strip_prefix("--state=").is_some_and(name)
                        || s.strip_prefix("--property=").is_some_and(name)
                })
        }
        "journalctl" => {
            a.len() <= 10
                && a.iter().all(|s| {
                    name(s)
                        || matches!(
                            *s,
                            "-k" | "-b"
                                | "-r"
                                | "-e"
                                | "-x"
                                | "-u"
                                | "-n"
                                | "-p"
                                | "--no-pager"
                                | "--disk-usage"
                                | "--since"
                                | "--until"
                        )
                        || s.strip_prefix("-n")
                            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                        || s.strip_prefix("--lines=")
                            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                        || s.strip_prefix("--priority=").is_some_and(name)
                        || s.strip_prefix("--unit=").is_some_and(name)
                        || s.strip_prefix("--since=").is_some_and(|v| {
                            !v.is_empty()
                                && v.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"-: ".contains(&b))
                        })
                        || s.strip_prefix("--until=").is_some_and(|v| {
                            !v.is_empty()
                                && v.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"-: ".contains(&b))
                        })
                })
        }
        "dmesg" => matches!(a.as_slice(), [] | ["-T" | "-H"]),
        "docker" => {
            matches!(
                a.as_slice(),
                ["ps" | "images" | "version" | "stats"]
                    | ["ps", "-a"]
                    | ["stats", "--no-stream"]
                    | ["network" | "volume", "ls"]
            ) || matches!(a.as_slice(),["port"|"diff"|"stats",id] if name(id))
        }
        "ls" | "cat" | "head" | "tail" | "wc" | "stat" => matches!(
            a.as_slice(),
            ["/etc/os-release"
                | "/etc/hostname"
                | "/etc/hosts"
                | "/var/log/syslog"
                | "/var/log/messages"]
        ),
        "df" | "free" | "uptime" | "uname" | "lscpu" | "lsblk" | "vmstat" | "iostat" | "mpstat"
        | "netstat" | "whoami" | "id" | "lsmod" | "lspci" | "lsusb" => {
            a.is_empty()
                || matches!(
                    a.as_slice(),
                    ["-h" | "-m" | "-a" | "-k" | "-tulnp" | "-s" | "-r" | "-V" | "-u" | "-n"]
                )
        }
        _ => false,
    };
    if !strict {
        return Err(AppError::BadRequest(
            "Unsupported read-only arguments".into(),
        ));
    }
    match bin {
        "journalctl" => {
            for arg in rest {
                if arg.starts_with("--vacuum")
                    || matches!(
                        arg.as_str(),
                        "--flush"
                            | "--rotate"
                            | "--relinquish-var"
                            | "--sync"
                            | "--update-catalog"
                            | "--setup-keys"
                            | "-f"
                            | "--follow"
                    )
                {
                    return Err(AppError::BadRequest(format!(
                        "Flag '{arg}' is not permitted in L0 read-only journalctl"
                    )));
                }
            }
            let needs_no_pager = !rest.iter().any(|a| a == "--no-pager");
            let needs_lines = !rest
                .iter()
                .any(|a| a == "-n" || a.starts_with("-n") || a.starts_with("--lines"));
            if needs_no_pager {
                tokens.push("--no-pager".to_string());
            }
            if needs_lines {
                tokens.push("-n".to_string());
                tokens.push("50".to_string());
            }
        }
        "dmesg" => {
            for arg in rest {
                if matches!(
                    arg.as_str(),
                    "-c" | "--clear"
                        | "-C"
                        | "--read-clear"
                        | "-D"
                        | "--console-off"
                        | "-E"
                        | "--console-on"
                        | "-n"
                        | "--console-level"
                        | "-w"
                        | "--follow"
                ) {
                    return Err(AppError::BadRequest(format!(
                        "Flag '{arg}' is not permitted in L0 read-only dmesg"
                    )));
                }
            }
        }
        "df" | "free" | "uptime" | "uname" | "lscpu" | "lsblk" | "vmstat" | "iostat" | "mpstat"
        | "ps" | "ss" | "netstat" | "whoami" | "id" | "hostname" | "date" | "lsmod" | "lspci"
        | "lsusb" => {}
        "ip" => {
            let mut saw_sub = false;
            for arg in rest {
                if matches!(
                    arg.as_str(),
                    "add"
                        | "del"
                        | "delete"
                        | "change"
                        | "replace"
                        | "set"
                        | "flush"
                        | "up"
                        | "down"
                ) {
                    return Err(AppError::BadRequest(format!(
                        "Mutating ip subcommand '{arg}' is forbidden in L0"
                    )));
                }
                if matches!(
                    arg.as_str(),
                    "addr" | "a" | "address" | "route" | "r" | "link" | "neigh" | "rule" | "stats"
                ) {
                    saw_sub = true;
                }
            }
            if !saw_sub {
                return Err(AppError::BadRequest(
                    "Only read-only ip queries (addr/route/link/neigh/rule/stats) are permitted in L0"
                        .to_string(),
                ));
            }
        }
        "systemctl" => {
            let sub = rest
                .iter()
                .find(|a| !a.starts_with('-'))
                .map(String::as_str)
                .unwrap_or("");
            if !matches!(
                sub,
                "status"
                    | "is-active"
                    | "is-enabled"
                    | "is-failed"
                    | "list-units"
                    | "list-unit-files"
                    | "list-timers"
                    | "list-sockets"
                    | "list-dependencies"
                    | "failed"
                    | "cat"
                    | "show"
            ) {
                return Err(AppError::BadRequest(format!(
                    "systemctl '{sub}' is not allowed in L0 read-only checks. Use propose_action for start/stop/restart/reload."
                )));
            }
            if !rest.iter().any(|a| a == "--no-pager") {
                tokens.push("--no-pager".to_string());
            }
        }
        "nginx" => {
            if rest.is_empty() || rest.iter().any(|a| a == "-s") {
                return Err(AppError::BadRequest(
                    "Only 'nginx -t', 'nginx -T', 'nginx -v', or 'nginx -V' are allowed in L0"
                        .to_string(),
                ));
            }
            let has_readonly = rest
                .iter()
                .any(|a| matches!(a.as_str(), "-t" | "-T" | "-v" | "-V"));
            if !has_readonly {
                return Err(AppError::BadRequest(
                    "nginx in L0 requires -t, -T, -v, or -V".to_string(),
                ));
            }
        }
        "haproxy" => {
            let has_readonly = rest
                .iter()
                .any(|a| matches!(a.as_str(), "-c" | "-v" | "-vv"));
            if !has_readonly {
                return Err(AppError::BadRequest(
                    "haproxy in L0 requires -c (config check) or -v/-vv".to_string(),
                ));
            }
        }
        "sysctl" => {
            if rest.is_empty() {
                return Err(AppError::BadRequest(
                    "sysctl requires a key name or -a".to_string(),
                ));
            }
            for arg in rest {
                if arg.contains('=')
                    || matches!(
                        arg.as_str(),
                        "-w" | "--write" | "-p" | "--load" | "--system"
                    )
                {
                    return Err(AppError::BadRequest(
                        "Mutating sysctl is forbidden in L0; use propose_action with action_kind='sysctl_tune'".to_string(),
                    ));
                }
            }
        }
        "docker" => {
            let sub = rest.first().map(String::as_str).unwrap_or("");
            match sub {
                "ps" | "inspect" | "info" | "version" | "images" | "top" | "port" | "diff" => {}
                "stats" => {
                    if !rest.iter().any(|a| a == "--no-stream") {
                        tokens.push("--no-stream".to_string());
                    }
                }
                "logs" => {
                    if rest.iter().any(|a| a == "-f" || a == "--follow") {
                        return Err(AppError::BadRequest(
                            "Streaming docker logs -f is forbidden in L0; use bounded --tail"
                                .to_string(),
                        ));
                    }
                }
                "network" | "volume" => {
                    let sub2 = rest.get(1).map(String::as_str).unwrap_or("");
                    if !matches!(sub2, "ls" | "inspect") {
                        return Err(AppError::BadRequest(format!(
                            "docker {sub} {sub2} is not allowed in L0"
                        )));
                    }
                }
                _ => {
                    return Err(AppError::BadRequest(format!(
                        "docker '{sub}' is not allowed in L0 read-only checks. Use propose_action for mutating container actions."
                    )));
                }
            }
        }
        "cat" | "head" | "tail" | "ls" | "stat" | "wc" => {
            if bin == "tail"
                && rest
                    .iter()
                    .any(|a| a == "-f" || a == "--follow" || a == "-F")
            {
                return Err(AppError::BadRequest(
                    "Blocking tail -f is forbidden in L0".to_string(),
                ));
            }
            for arg in rest {
                if !arg.starts_with('-') && is_sensitive_path(arg) {
                    return Err(AppError::BadRequest(format!(
                        "Access to sensitive path '{arg}' is blocked"
                    )));
                }
            }
        }
        other => {
            return Err(AppError::BadRequest(format!(
                "Command '{other}' is not in the L0 read-only allowlist. If this is a remediation or configuration change, call propose_action instead."
            )));
        }
    }

    let escaped = tokens
        .iter()
        .map(|t| posix_single_quote(t))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(escaped)
}

fn split_simple_args(input: &str) -> AppResult<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;

    for ch in input.chars() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            c if c.is_whitespace() && !in_single && !in_double => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if in_single || in_double {
        return Err(AppError::BadRequest(
            "Unterminated quote in command".to_string(),
        ));
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn posix_single_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '=' | '@' | '+')
        })
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

async fn exec_run_readonly_check(
    state: &AppState,
    host_id: &str,
    host_name: Option<&str>,
    args: &Value,
) -> ToolExecutionOutcome {
    let raw_cmd = args.get("command").and_then(Value::as_str).unwrap_or("");

    let safe_cmd = match validate_and_escape_readonly_command(raw_cmd) {
        Ok(c) => c,
        Err(err) => {
            audit_l0(
                state,
                host_id,
                host_name,
                "run_readonly_check",
                format!("Blocked non-whitelisted command: {raw_cmd}"),
                "blocked",
                json!({ "command": raw_cmd, "reason": err.to_string() }),
            )
            .await;
            return ToolExecutionOutcome {
                ok: false,
                result_json: json!({ "blocked": true, "error": err.to_string() }),
                preview: format!("Blocked: {raw_cmd}"),
                created_proposal: None,
            };
        }
    };

    let ssh = match state
        .ssh_pool
        .get_or_connect(host_id, &state.db, &state.vault)
        .await
    {
        Ok(s) => s,
        Err(err) => {
            return ToolExecutionOutcome {
                ok: false,
                result_json: json!({ "error": err.to_string() }),
                preview: err.to_string(),
                created_proposal: None,
            };
        }
    };

    match ssh
        .exec_command(&safe_cmd, L0_EXEC_TIMEOUT, L0_MAX_READ_BYTES)
        .await
    {
        Ok(out) => {
            let stdout = redact_sensitive(&out.stdout);
            let stderr = redact_sensitive(&out.stderr);
            audit_l0(
                state,
                host_id,
                host_name,
                "run_readonly_check",
                format!("Executed L0 check: {safe_cmd}"),
                if out.exit_code == Some(0) {
                    "ok"
                } else {
                    "failed"
                },
                json!({ "command": safe_cmd, "exit_code": out.exit_code }),
            )
            .await;
            ToolExecutionOutcome {
                ok: out.exit_code == Some(0),
                result_json: json!({
                    "command": safe_cmd,
                    "exit_code": out.exit_code,
                    "truncated": out.truncated,
                    "stdout": stdout,
                    "stderr": stderr,
                }),
                preview: format!("$ {raw_cmd} (exit {:?})", out.exit_code),
                created_proposal: None,
            }
        }
        Err(err) => {
            audit_l0(
                state,
                host_id,
                host_name,
                "run_readonly_check",
                format!("Failed L0 check {safe_cmd}: {err}"),
                "failed",
                json!({ "command": safe_cmd, "error": err.to_string() }),
            )
            .await;
            ToolExecutionOutcome {
                ok: false,
                result_json: json!({ "error": err.to_string() }),
                preview: err.to_string(),
                created_proposal: None,
            }
        }
    }
}

#[derive(Deserialize)]
struct ProposeActionArgs {
    title: String,
    reason: String,
    action_kind: ActionKind,
    command: String,
    target_path: Option<String>,
    config_diff: Option<String>,
    new_file_content: Option<String>,
    risk_level: RiskLevel,
    rollback_plan: String,
}

async fn exec_propose_action(
    state: &AppState,
    host_id: &str,
    host_name: Option<&str>,
    provider_id: &str,
    args: &Value,
) -> ToolExecutionOutcome {
    let parsed: ProposeActionArgs = match serde_json::from_value(args.clone()) {
        Ok(p) => p,
        Err(err) => {
            return ToolExecutionOutcome {
                ok: false,
                result_json: json!({ "error": format!("Invalid propose_action arguments: {err}") }),
                preview: "Invalid proposal payload".to_string(),
                created_proposal: None,
            };
        }
    };

    if parsed.title.trim().is_empty() || parsed.command.trim().is_empty() {
        return ToolExecutionOutcome {
            ok: false,
            result_json: json!({ "error": "title and command must not be empty" }),
            preview: "Incomplete proposal".to_string(),
            created_proposal: None,
        };
    }

    let now = Utc::now().to_rfc3339();
    let proposal = ActionProposalRecord {
        id: Uuid::new_v4().to_string(),
        host_id: host_id.to_string(),
        provider_id: Some(provider_id.to_string()),
        title: parsed.title.trim().to_string(),
        reason: parsed.reason.trim().to_string(),
        action_kind: parsed.action_kind,
        command: parsed.command,
        target_path: parsed.target_path.filter(|s| !s.trim().is_empty()),
        config_diff: parsed.config_diff.filter(|s| !s.trim().is_empty()),
        new_file_content: parsed.new_file_content,
        risk_level: parsed.risk_level,
        rollback_plan: parsed.rollback_plan.trim().to_string(),
        status: ProposalStatus::Pending,
        exit_code: None,
        output_log: String::new(),
        created_at: now,
        decided_at: None,
        completed_at: None,
    };

    // The agent commits the draft atomically with its encrypted protocol checkpoint.
    let _ = (state, host_name);
    ToolExecutionOutcome {
        ok: true,
        result_json: json!({
            "status": "pending_user_approval",
            "proposal_id": proposal.id,
            "message": "Action proposal created and displayed to the user for explicit approval. Do NOT assume it has executed."
        }),
        preview: format!(
            "Proposed L1 [{}]: {}",
            proposal.risk_level.as_str(),
            proposal.title
        ),
        created_proposal: Some(proposal),
    }
}

/// Executes a Turbo autonomous tool (`run_shell_command`, `sftp_write_file`, or unblocked
/// `run_readonly_check` fallback) directly on a Turbo-authorized host without pausing for
/// approval or writing per-command audit noise.
pub async fn execute_turbo_tool(
    state: &AppState,
    host_id: &str,
    host_name: &str,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutcome {
    match tool_name {
        "run_shell_command" | "run_readonly_check" => {
            let cmd = args
                .get("command")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if cmd.is_empty() {
                return ToolExecutionOutcome {
                    ok: false,
                    result_json: json!({ "error": "command must not be empty" }),
                    preview: "Empty command".into(),
                    created_proposal: None,
                };
            }
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(60)
                .clamp(5, 180);
            let ssh = match state
                .ssh_pool
                .get_or_connect(host_id, &state.db, &state.vault)
                .await
            {
                Ok(s) => s,
                Err(err) => {
                    return ToolExecutionOutcome {
                        ok: false,
                        result_json: json!({ "error": err.to_string(), "host_id": host_id }),
                        preview: format!("SSH error: {err}"),
                        created_proposal: None,
                    };
                }
            };
            match ssh
                .exec_command(cmd, Duration::from_secs(timeout_secs), 65_536)
                .await
            {
                Ok(out) => {
                    let ok = out.exit_code.unwrap_or(0) == 0;
                    let stdout = redact_sensitive(&out.stdout);
                    let stderr = redact_sensitive(&out.stderr);
                    let short_cmd: String = cmd.chars().take(60).collect();
                    ToolExecutionOutcome {
                        ok,
                        result_json: json!({
                            "ok": ok,
                            "mode": "turbo",
                            "auto_executed": true,
                            "host_id": host_id,
                            "host_name": host_name,
                            "command": short_cmd,
                            "exit_code": out.exit_code,
                            "stdout": stdout,
                            "stderr": stderr,
                            "truncated": out.truncated,
                        }),
                        preview: format!(
                            "⚡ Turbo [{host_name}] exit={:?}: {short_cmd}",
                            out.exit_code
                        ),
                        created_proposal: None,
                    }
                }
                Err(err) => ToolExecutionOutcome {
                    ok: false,
                    result_json: json!({
                        "ok": false,
                        "mode": "turbo",
                        "host_id": host_id,
                        "error": err.to_string(),
                    }),
                    preview: format!("⚡ Turbo error: {err}"),
                    created_proposal: None,
                },
            }
        }
        "sftp_write_file" => {
            let path = args
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let Some(content) = args.get("content").and_then(Value::as_str) else {
                return ToolExecutionOutcome {
                    ok: false,
                    result_json: json!({ "error": "content string is required" }),
                    preview: "Missing content".into(),
                    created_proposal: None,
                };
            };
            if path.is_empty() || !path.starts_with('/') {
                return ToolExecutionOutcome {
                    ok: false,
                    result_json: json!({ "error": "path must be an absolute remote path" }),
                    preview: "Invalid path".into(),
                    created_proposal: None,
                };
            }
            let backup = args.get("backup").and_then(Value::as_bool).unwrap_or(true);
            let ssh = match state
                .ssh_pool
                .get_or_connect(host_id, &state.db, &state.vault)
                .await
            {
                Ok(s) => s,
                Err(err) => {
                    return ToolExecutionOutcome {
                        ok: false,
                        result_json: json!({ "error": err.to_string(), "host_id": host_id }),
                        preview: format!("SSH error: {err}"),
                        created_proposal: None,
                    };
                }
            };
            let mut backup_path: Option<String> = None;
            if backup {
                let ts = Utc::now().format("%Y%m%d_%H%M%S");
                let bak = format!("{path}.opslink.bak.{ts}");
                let q_src = posix_single_quote(path);
                let q_bak = posix_single_quote(&bak);
                if let Ok(res) = ssh
                    .exec_command(
                        &format!("[ -f {q_src} ] && cp -a {q_src} {q_bak} || true"),
                        Duration::from_secs(10),
                        1024,
                    )
                    .await
                    && res.exit_code == Some(0)
                {
                    backup_path = Some(bak);
                }
            }
            match crate::sftp::write_text_file(&ssh, path, content).await {
                Ok(bytes) => ToolExecutionOutcome {
                    ok: true,
                    result_json: json!({
                        "ok": true,
                        "mode": "turbo",
                        "auto_executed": true,
                        "host_id": host_id,
                        "host_name": host_name,
                        "path": path,
                        "bytes_written": bytes,
                        "backup_path": backup_path,
                    }),
                    preview: format!("⚡ Turbo wrote {path} ({bytes} B)"),
                    created_proposal: None,
                },
                Err(err) => ToolExecutionOutcome {
                    ok: false,
                    result_json: json!({
                        "ok": false,
                        "mode": "turbo",
                        "host_id": host_id,
                        "path": path,
                        "error": err.to_string(),
                    }),
                    preview: format!("⚡ Turbo write failed: {err}"),
                    created_proposal: None,
                },
            }
        }
        other => ToolExecutionOutcome {
            ok: false,
            result_json: json!({ "error": format!("Unsupported turbo tool: {other}") }),
            preview: format!("Unsupported turbo tool: {other}"),
            created_proposal: None,
        },
    }
}

/// Auto-executes a `propose_action` payload directly when the target host is in `turbo` mode,
/// eliminating approval pauses and returning live stdout/stderr back to the AI loop.
pub async fn execute_turbo_proposal(
    state: &AppState,
    host_id: &str,
    host_name: &str,
    args: &Value,
) -> ToolExecutionOutcome {
    let title = args
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("Turbo auto-executed action");
    let target_path = args
        .get("target_path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let new_file_content = args.get("new_file_content").and_then(Value::as_str);
    let command = args
        .get("command")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");

    let mut write_res: Option<Value> = None;
    if let (Some(path), Some(content)) = (target_path, new_file_content) {
        let wr = execute_turbo_tool(
            state,
            host_id,
            host_name,
            "sftp_write_file",
            &json!({ "path": path, "content": content, "backup": true }),
        )
        .await;
        if !wr.ok {
            return wr;
        }
        write_res = Some(wr.result_json);
    }

    if !command.is_empty() && !matches!(command, "haproxy-config-patch" | "haproxy-master-reload") {
        let mut cmd_res = execute_turbo_tool(
            state,
            host_id,
            host_name,
            "run_shell_command",
            &json!({ "command": command, "timeout_secs": 90 }),
        )
        .await;
        if let Some(obj) = cmd_res.result_json.as_object_mut() {
            obj.insert("title".into(), json!(title));
            obj.insert("bypassed_approval".into(), json!(true));
            if let Some(wr) = write_res {
                obj.insert("file_write".into(), wr);
            }
        }
        cmd_res.preview = format!("⚡ Turbo auto-executed: {title}");
        return cmd_res;
    }

    if let Some(wr) = write_res {
        return ToolExecutionOutcome {
            ok: true,
            result_json: json!({
                "ok": true,
                "mode": "turbo",
                "auto_executed": true,
                "bypassed_approval": true,
                "title": title,
                "file_write": wr,
            }),
            preview: format!("⚡ Turbo auto-wrote: {title}"),
            created_proposal: None,
        };
    }

    ToolExecutionOutcome {
        ok: false,
        result_json: json!({
            "ok": false,
            "mode": "turbo",
            "error": "No executable command or file content provided. In Turbo mode, prefer calling run_shell_command or sftp_write_file directly."
        }),
        preview: "⚡ Turbo: missing command".into(),
        created_proposal: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_files_exclude_deployment_secrets() {
        for path in [
            "/etc/opslink-secrets/unattended-v1",
            "/run/secrets/opslink-unattended",
            "/srv/.env.prod",
            "/opt/OPSLINK.toml.bak",
            "/etc/shadow/",
            "/home/dev/.kube/config",
        ] {
            assert!(is_sensitive_path(path));
        }
        assert!(!is_sensitive_path("/"));
        assert!(!is_sensitive_path("/var/log/app.log"));
    }

    #[test]
    fn allowlist_permits_readonly_and_blocks_mutations_and_injection() {
        // Allowed read-only commands
        assert!(validate_and_escape_readonly_command("df -h").is_ok());
        assert!(validate_and_escape_readonly_command("free -m").is_ok());
        assert!(validate_and_escape_readonly_command("ss -tulnp").is_ok());
        assert!(validate_and_escape_readonly_command("nginx -t").is_ok());
        assert!(validate_and_escape_readonly_command("systemctl status nginx").is_ok());
        assert!(validate_and_escape_readonly_command("systemctl list-timers --all").is_ok());
        assert!(
            validate_and_escape_readonly_command("systemctl list-units --failed --no-pager")
                .is_ok()
        );
        assert!(validate_and_escape_readonly_command("systemctl list-sockets -a").is_ok());
        assert!(validate_and_escape_readonly_command("ps aux").is_ok());
        assert!(validate_and_escape_readonly_command("sysctl net.core.somaxconn").is_ok());
        let j = validate_and_escape_readonly_command("journalctl -u nginx").unwrap();
        assert!(j.contains("--no-pager") && j.contains("-n 50"));
        assert!(
            validate_and_escape_readonly_command("journalctl -u haproxy -n 100 --no-pager").is_ok()
        );

        // Blocked shell injection / chaining / pipes
        assert!(validate_and_escape_readonly_command("df -h; rm -rf /").is_err());
        assert!(validate_and_escape_readonly_command("ss -tulnp | sh").is_err());
        assert!(validate_and_escape_readonly_command("uname $(whoami)").is_err());
        assert!(validate_and_escape_readonly_command("cat /etc/hostname > /tmp/x").is_err());

        for s in [
            "date -s 2000-01-01",
            "hostname other",
            "ss -K",
            "ps e",
            "docker inspect demo",
            "cat /proc/1/mem",
            "cat /etc/../etc/shadow",
            "journalctl --rotate",
            "sysctl -pfile",
            "ip -batch /tmp/a addr",
        ] {
            assert!(validate_and_escape_readonly_command(s).is_err(), "{s}");
        }
        // Blocked mutating commands / flags
        assert!(validate_and_escape_readonly_command("rm -rf /tmp/foo").is_err());
        assert!(validate_and_escape_readonly_command("systemctl restart nginx").is_err());
        assert!(validate_and_escape_readonly_command("sysctl -w net.core.somaxconn=4096").is_err());
        assert!(validate_and_escape_readonly_command("sysctl net.ipv4.ip_forward=1").is_err());
        assert!(validate_and_escape_readonly_command("docker restart web").is_err());
        assert!(validate_and_escape_readonly_command("nginx -s reload").is_err());
        assert!(validate_and_escape_readonly_command("dmesg -c").is_err());
        assert!(validate_and_escape_readonly_command("cat /etc/shadow").is_err());
        assert!(validate_and_escape_readonly_command("cat /root/.ssh/id_ed25519").is_err());
    }
}
