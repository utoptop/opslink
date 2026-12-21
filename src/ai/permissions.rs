use std::collections::HashMap;

use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::db::Database;
use crate::error::{AppError, AppResult};

/// Per-(user, host) AI Copilot permission mode.
///
/// L0 read-only tools are filtered both at model `tools` registration time and at
/// dispatch time according to this policy. L1 mutating actions ALWAYS require
/// explicit human approval via `propose_action` regardless of mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiPermissionMode {
    /// Basic metrics, metric history, container listing, docker logs, and L1 proposals.
    BasicMonitor,
    /// Controlled SSH diagnostic sessions, 14 deep read-only profiles, SFTP config inspection,
    /// allowlisted read-only checks, and multi-sample diagnostics.
    DeepDiagnostic,
    /// Everything in `DeepDiagnostic` plus read-only inspection of user-authorized,
    /// redacted collaborative SSH terminal output.
    CollabTerminal,
    /// Full autonomous operator mode explicitly opted-in per host by an Administrator:
    /// unlocks direct SSH command execution, SFTP file writes, and auto-execution of
    /// change proposals without pausing for per-step human approval.
    Turbo,
}

impl AiPermissionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BasicMonitor => "basic_monitor",
            Self::DeepDiagnostic => "deep_diagnostic",
            Self::CollabTerminal => "collab_terminal",
            Self::Turbo => "turbo",
        }
    }

    pub fn display_zh(self) -> &'static str {
        match self {
            Self::BasicMonitor => "基础监控模式",
            Self::DeepDiagnostic => "深度诊断模式",
            Self::CollabTerminal => "人工协同终端模式",
            Self::Turbo => "Turbo 全自动模式",
        }
    }

    pub fn parse(raw: &str) -> AppResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "basic_monitor" | "basic" => Ok(Self::BasicMonitor),
            "deep_diagnostic" | "deep" | "diagnostic" => Ok(Self::DeepDiagnostic),
            "collab_terminal" | "collab" | "collaborative" => Ok(Self::CollabTerminal),
            "turbo" | "auto" | "autonomous" => Ok(Self::Turbo),
            other => Err(AppError::BadRequest(format!(
                "Invalid AI permission mode '{other}' (expected basic_monitor, deep_diagnostic, collab_terminal, or turbo)"
            ))),
        }
    }

    pub fn allows(self, required: Self) -> bool {
        self >= required
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HostPermissionEntry {
    pub username: String,
    pub host_id: String,
    pub host_name: Option<String>,
    pub mode: AiPermissionMode,
    pub inherited_default: bool,
    pub updated_by: Option<String>,
    pub updated_at: Option<String>,
}

/// Default mode when no explicit `(username, host_id)` policy row is stored.
///
/// Administrators default to `deep_diagnostic` (overridable via `OPSLINK_DEFAULT_AI_MODE`)
/// so autonomous deep read-only diagnostics work seamlessly once the Vault is unlocked.
/// Non-admin roles (`approver`, `viewer`) default strictly to `basic_monitor` until an
/// administrator explicitly grants higher per-host permission.
pub fn default_mode_for_role(role: &str) -> AiPermissionMode {
    if role == "admin" {
        if let Ok(env_mode) = crate::config::value("OPSLINK_DEFAULT_AI_MODE")
            && let Ok(parsed) = AiPermissionMode::parse(&env_mode)
        {
            return parsed;
        }
        AiPermissionMode::DeepDiagnostic
    } else {
        AiPermissionMode::BasicMonitor
    }
}

/// Minimum permission mode required to register and execute a given AI tool on a host.
/// Returns `None` for host-independent tools (usage / planning).
pub fn tool_required_mode(tool_name: &str) -> Option<AiPermissionMode> {
    if crate::ai::context::USAGE.contains(&tool_name)
        || matches!(tool_name, "update_plan" | "generate_image")
    {
        return None;
    }
    match tool_name {
        "get_host_metrics"
        | "get_metric_history"
        | "list_docker_containers"
        | "get_docker_logs"
        | "propose_action" => Some(AiPermissionMode::BasicMonitor),

        "run_shell_command" | "sftp_write_file" => Some(AiPermissionMode::Turbo),

        "read_shared_terminal" | "terminal_send_input" => Some(AiPermissionMode::CollabTerminal),

        "ssh_session_open"
        | "ssh_session_status"
        | "ssh_session_close"
        | "ssh_diagnostic"
        | "sftp_read_config"
        | "run_readonly_check"
        | "compare_metric_snapshots" => Some(AiPermissionMode::DeepDiagnostic),

        name if crate::ai::diagnostics::NAMES.contains(&name) => {
            Some(AiPermissionMode::DeepDiagnostic)
        }

        _ => Some(AiPermissionMode::DeepDiagnostic),
    }
}

pub fn check_tool_permission(
    tool_name: &str,
    host_name: &str,
    granted: AiPermissionMode,
) -> Result<(), String> {
    let Some(required) = tool_required_mode(tool_name) else {
        return Ok(());
    };
    if granted.allows(required) {
        Ok(())
    } else {
        Err(format!(
            "权限不足：工具 `{tool_name}` 在主机 `{host_name}` 需要「{}」({}), 当前已授权模式为「{}」({})。请在 Copilot 右侧权限面板或账号与安全页为该主机开启对应模式。",
            required.display_zh(),
            required.as_str(),
            granted.display_zh(),
            granted.as_str(),
        ))
    }
}

/// Resolve the effective AI permission mode for `(username, role, host_id)`.
pub async fn resolve_host_mode(
    db: &Database,
    username: &str,
    role: &str,
    host_id: &str,
) -> AppResult<(AiPermissionMode, bool)> {
    let user = username.to_string();
    let hid = host_id.to_string();
    let explicit: Option<String> = db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT mode FROM ai_host_permissions WHERE username = ?1 AND host_id = ?2",
                params![user, hid],
                |r| r.get::<_, String>(0),
            )
            .optional()?)
        })
        .await?;

    if let Some(raw) = explicit
        && let Ok(parsed) = AiPermissionMode::parse(&raw)
    {
        return Ok((parsed, false));
    }
    Ok((default_mode_for_role(role), true))
}

/// Resolve effective AI permission modes for a list of target hosts.
pub async fn resolve_modes_for_hosts(
    db: &Database,
    username: &str,
    role: &str,
    host_ids: &[String],
) -> AppResult<HashMap<String, (AiPermissionMode, bool)>> {
    let user = username.to_string();
    let explicit_map: HashMap<String, AiPermissionMode> = db
        .with_conn(move |c| {
            let mut stmt =
                c.prepare("SELECT host_id, mode FROM ai_host_permissions WHERE username = ?1")?;
            let rows = stmt
                .query_map([user], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            let mut out = HashMap::new();
            for (hid, mode_raw) in rows {
                if let Ok(m) = AiPermissionMode::parse(&mode_raw) {
                    out.insert(hid, m);
                }
            }
            Ok(out)
        })
        .await?;

    let fallback = default_mode_for_role(role);
    let mut out = HashMap::with_capacity(host_ids.len());
    for hid in host_ids {
        if let Some(&m) = explicit_map.get(hid) {
            out.insert(hid.clone(), (m, false));
        } else {
            out.insert(hid.clone(), (fallback, true));
        }
    }
    Ok(out)
}

/// Persist an explicit per-(user, host) AI permission mode.
pub async fn set_host_mode(
    db: &Database,
    target_username: &str,
    host_id: &str,
    mode: AiPermissionMode,
    updated_by: &str,
) -> AppResult<HostPermissionEntry> {
    let uname = target_username.trim().to_ascii_lowercase();
    let hid = host_id.to_string();
    let actor = updated_by.to_string();
    let mode_str = mode.as_str().to_string();
    let now = Utc::now().to_rfc3339();

    let host_name: String = db
        .with_conn(move |c| {
            let host_name: String = c
                .query_row("SELECT name FROM hosts WHERE id = ?1", [&hid], |r| r.get(0))
                .optional()?
                .ok_or_else(|| AppError::NotFound(format!("Host '{hid}' not found")))?;

            // Validate user exists if managed users table is populated.
            let has_users: bool =
                c.query_row("SELECT EXISTS(SELECT 1 FROM users)", [], |r| r.get(0))?;
            if has_users {
                let exists: bool = c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE username = ?1)",
                    [&uname],
                    |r| r.get(0),
                )?;
                if !exists {
                    return Err(AppError::NotFound(format!("User '{uname}' not found")));
                }
            }

            c.execute(
                "INSERT INTO ai_host_permissions (username, host_id, mode, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(username, host_id) DO UPDATE SET
                   mode = excluded.mode,
                   updated_by = excluded.updated_by,
                   updated_at = excluded.updated_at",
                params![uname, hid, mode_str, actor, now],
            )?;

            c.execute(
                "INSERT INTO audit_logs (timestamp, category, host_id, host_name, action, summary, status, details_json)
                 VALUES (?1, 'ai_permission', ?2, ?3, 'set_mode', ?4, 'ok', ?5)",
                params![
                    now,
                    hid,
                    host_name,
                    format!("Set AI mode for user '{uname}' on '{host_name}' to {mode_str}"),
                    serde_json::json!({
                        "target_username": uname,
                        "mode": mode_str,
                        "updated_by": actor,
                    })
                    .to_string()
                ],
            )?;

            Ok(host_name)
        })
        .await?;

    Ok(HostPermissionEntry {
        username: target_username.trim().to_ascii_lowercase(),
        host_id: host_id.to_string(),
        host_name: Some(host_name),
        mode,
        inherited_default: false,
        updated_by: Some(updated_by.to_string()),
        updated_at: Some(Utc::now().to_rfc3339()),
    })
}

/// List effective permissions for a user across all hosts (or all explicit rows if `username` is None).
pub async fn list_permissions(
    db: &Database,
    filter_username: Option<&str>,
    fallback_role: &str,
) -> AppResult<Vec<HostPermissionEntry>> {
    let filter_user = filter_username.map(|u| u.trim().to_ascii_lowercase());
    let fallback = default_mode_for_role(fallback_role);

    db.with_conn(move |c| {
        if let Some(uname) = filter_user {
            let mut stmt = c.prepare(
                "SELECT h.id, h.name, p.mode, p.updated_by, p.updated_at
                 FROM hosts h
                 LEFT JOIN ai_host_permissions p
                   ON p.host_id = h.id AND p.username = ?1
                 ORDER BY h.name ASC",
            )?;
            let rows = stmt
                .query_map([&uname], |r| {
                    let hid: String = r.get(0)?;
                    let hname: String = r.get(1)?;
                    let mode_raw: Option<String> = r.get(2)?;
                    let updated_by: Option<String> = r.get(3)?;
                    let updated_at: Option<String> = r.get(4)?;
                    let (mode, inherited) = match mode_raw
                        .as_deref()
                        .and_then(|s| AiPermissionMode::parse(s).ok())
                    {
                        Some(m) => (m, false),
                        None => (fallback, true),
                    };
                    Ok(HostPermissionEntry {
                        username: uname.clone(),
                        host_id: hid,
                        host_name: Some(hname),
                        mode,
                        inherited_default: inherited,
                        updated_by,
                        updated_at,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        } else {
            let mut stmt = c.prepare(
                "SELECT p.username, p.host_id, h.name, p.mode, p.updated_by, p.updated_at
                 FROM ai_host_permissions p
                 LEFT JOIN hosts h ON h.id = p.host_id
                 ORDER BY p.username ASC, h.name ASC",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    let mode_raw: String = r.get(3)?;
                    let mode =
                        AiPermissionMode::parse(&mode_raw).unwrap_or(AiPermissionMode::BasicMonitor);
                    Ok(HostPermissionEntry {
                        username: r.get(0)?,
                        host_id: r.get(1)?,
                        host_name: r.get(2)?,
                        mode,
                        inherited_default: false,
                        updated_by: r.get(4)?,
                        updated_at: r.get(5)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_hierarchy_and_denial_messages() {
        assert!(AiPermissionMode::CollabTerminal.allows(AiPermissionMode::BasicMonitor));
        assert!(AiPermissionMode::CollabTerminal.allows(AiPermissionMode::DeepDiagnostic));
        assert!(AiPermissionMode::DeepDiagnostic.allows(AiPermissionMode::BasicMonitor));
        assert!(!AiPermissionMode::BasicMonitor.allows(AiPermissionMode::DeepDiagnostic));
        assert!(!AiPermissionMode::DeepDiagnostic.allows(AiPermissionMode::CollabTerminal));

        assert!(check_tool_permission("get_host_metrics", "dm", AiPermissionMode::BasicMonitor).is_ok());
        assert!(check_tool_permission("ssh_diagnostic", "dm", AiPermissionMode::BasicMonitor).is_err());
        assert!(check_tool_permission("ssh_diagnostic", "dm", AiPermissionMode::DeepDiagnostic).is_ok());
        assert!(
            check_tool_permission("read_shared_terminal", "dm", AiPermissionMode::DeepDiagnostic)
                .is_err()
        );
        assert!(
            check_tool_permission("read_shared_terminal", "dm", AiPermissionMode::CollabTerminal)
                .is_ok()
        );
        assert!(
            check_tool_permission("run_shell_command", "dm", AiPermissionMode::CollabTerminal)
                .is_err()
        );
        assert!(
            check_tool_permission("sftp_write_file", "dm", AiPermissionMode::DeepDiagnostic)
                .is_err()
        );
        assert!(check_tool_permission("run_shell_command", "dm", AiPermissionMode::Turbo).is_ok());
        assert!(check_tool_permission("sftp_write_file", "dm", AiPermissionMode::Turbo).is_ok());
        assert!(AiPermissionMode::Turbo.allows(AiPermissionMode::CollabTerminal));
    }
}
