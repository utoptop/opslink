//! MCP Server Governance & Unified Tool Registry (Sections 9 & 10).
//!
//! Security policy:
//! - Local command/stdio MCP spawning is DISABLED by default.
//! - Remote HTTP/SSE MCP servers require explicit administrator registration, SSRF & LAN
//!   allowlist validation, per-tool allowlisting, risk classification, timeouts, and auditing.
//! - MCP tools enter the unified Tool Registry and NEVER bypass host permission/approval rules.

mod remote;

use std::time::Duration;

use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::ssrf::validate_outbound_url;
use crate::ai::redactor::redact_sensitive;
use crate::db::models::NewAuditLog;
use crate::error::{AppError, AppResult};
use crate::state::AppState;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerDto {
    pub id: String,
    pub name: String,
    pub transport: String,
    pub base_url: String,
    pub has_headers: bool,
    pub enabled: bool,
    pub allowlisted_tools: Vec<String>,
    pub timeout_secs: i64,
    pub risk_level: String,
    pub last_tested_at: Option<String>,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateMcpServerRequest {
    pub name: String,
    pub transport: Option<String>,
    pub base_url: String,
    pub headers: Option<serde_json::Map<String, Value>>,
    pub enabled: Option<bool>,
    #[serde(default)]
    pub allowlisted_tools: Vec<String>,
    pub timeout_secs: Option<i64>,
    pub risk_level: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolRegistryItemDto {
    pub id: String,
    pub name: String,
    pub module: String,
    pub description: String,
    pub risk_level: String,
    pub approval_policy: String,
    pub required_mode: String,
    pub readonly: bool,
    pub parallel_safe: bool,
    pub timeout_secs: i64,
    pub max_calls: i64,
    pub max_output_bytes: i64,
    pub enabled: bool,
    pub source: String,
    pub mcp_server_id: Option<String>,
}

pub async fn list_mcp_servers(state: &AppState) -> AppResult<Vec<McpServerDto>> {
    state
        .db
        .with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, name, transport, base_url, encrypted_headers, enabled,
                        allowlisted_tools_json, timeout_secs, risk_level, last_tested_at,
                        last_status, last_error, created_at, updated_at
                 FROM ai_mcp_servers ORDER BY name COLLATE NOCASE ASC",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    let enc: Option<String> = r.get(4)?;
                    let allow_s: String = r.get(6)?;
                    Ok(McpServerDto {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        transport: r.get(2)?,
                        base_url: r.get(3)?,
                        has_headers: enc.as_deref().is_some_and(|s| !s.is_empty()),
                        enabled: r.get::<_, i64>(5)? != 0,
                        allowlisted_tools: serde_json::from_str(&allow_s).unwrap_or_default(),
                        timeout_secs: r.get(7)?,
                        risk_level: r.get(8)?,
                        last_tested_at: r.get(9)?,
                        last_status: r.get(10)?,
                        last_error: r.get(11)?,
                        created_at: r.get(12)?,
                        updated_at: r.get(13)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
}

pub async fn create_mcp_server(
    state: &AppState,
    actor: &str,
    req: CreateMcpServerRequest,
) -> AppResult<McpServerDto> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 80 {
        return Err(AppError::BadRequest("MCP server name must be 1..80 chars".into()));
    }
    let transport = match req.transport.as_deref().unwrap_or("streamable_http") {
        "http_sse" => "http_sse",
        "streamable_http" => "streamable_http",
        other => {
            return Err(AppError::BadRequest(format!(
                "Transport '{other}' is forbidden (local stdio spawning is disabled by security policy; use streamable_http or http_sse)"
            )));
        }
    };
    let url = validate_outbound_url(&state.db, &req.base_url, true, "mcp_server").await?;
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        return Err(AppError::BadRequest("Use a plain MCP endpoint URL and encrypted headers for authentication".into()));
    }
    if let Some(headers) = &req.headers {
        remote::headers(headers).map_err(|msg| AppError::BadRequest(msg.into()))?;
    }
    let risk = match req.risk_level.as_deref().unwrap_or("L1") {
        "L0" => "L0",
        "L1" => "L1",
        "L2" => "L2",
        "L3" => "L3",
        _ => "L1",
    };
    let id = Uuid::new_v4().to_string();
    let encrypted_headers = if let Some(h) = req.headers.filter(|m| !m.is_empty()) {
        Some(
            state
                .vault
                .encrypt(
                    format!("mcp_server:{id}:headers").as_bytes(),
                    &Value::Object(h).to_string(),
                )
                .await?,
        )
    } else {
        None
    };
    let now = Utc::now().to_rfc3339();
    let timeout = req.timeout_secs.unwrap_or(30).clamp(5, 120);
    let enabled = req.enabled.unwrap_or(false);
    let allow_json = serde_json::to_string(&req.allowlisted_tools)?;

    let dto = McpServerDto {
        id: id.clone(),
        name: name.clone(),
        transport: transport.into(),
        base_url: req.base_url.trim().to_string(),
        has_headers: encrypted_headers.is_some(),
        enabled,
        allowlisted_tools: req.allowlisted_tools,
        timeout_secs: timeout,
        risk_level: risk.into(),
        last_tested_at: None,
        last_status: None,
        last_error: None,
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    let dto_c = dto.clone();
    state
        .db
        .with_conn(move |c| {
            c.execute(
                "INSERT INTO ai_mcp_servers (
                    id, name, transport, base_url, encrypted_headers, enabled,
                    allowlisted_tools_json, timeout_secs, risk_level, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
                params![
                    dto_c.id,
                    dto_c.name,
                    dto_c.transport,
                    dto_c.base_url,
                    encrypted_headers,
                    i64::from(dto_c.enabled),
                    allow_json,
                    dto_c.timeout_secs,
                    dto_c.risk_level,
                    now,
                ],
            )?;
            Ok(())
        })
        .await?;

    let _ = state
        .db
        .insert_audit_log(NewAuditLog {
            category: "ai_mcp".into(),
            host_id: None,
            host_name: None,
            action: "mcp_server_created".into(),
            summary: format!("Admin '{actor}' registered MCP server '{}'", dto.name),
            status: "ok".into(),
            details_json: json!({ "id": dto.id, "transport": dto.transport, "risk": dto.risk_level }).to_string(),
        })
        .await;

    Ok(dto)
}

pub async fn delete_mcp_server(state: &AppState, id: &str) -> AppResult<bool> {
    let sid = id.to_string();
    state
        .db
        .with_conn(move |c| {
            let n = c.execute("DELETE FROM ai_mcp_servers WHERE id = ?1", [sid])?;
            Ok(n > 0)
        })
        .await
}

pub async fn toggle_mcp_server(
    state: &AppState,
    id: &str,
    enabled: bool,
    allowlisted_tools: Option<Vec<String>>,
) -> AppResult<bool> {
    let sid = id.to_string();
    let now = Utc::now().to_rfc3339();
    let allow_json = allowlisted_tools
        .map(|v| serde_json::to_string(&v))
        .transpose()?;
    state
        .db
        .with_conn(move |c| {
            let n = c.execute(
                "UPDATE ai_mcp_servers
                 SET enabled = ?2,
                     allowlisted_tools_json = COALESCE(?3, allowlisted_tools_json),
                     updated_at = ?4
                 WHERE id = ?1",
                params![sid, i64::from(enabled), allow_json, now],
            )?;
            Ok(n > 0)
        })
        .await
}

/// Tests remote MCP server connectivity and discovers its JSON-RPC `tools/list` catalog.
pub async fn test_and_discover_mcp_server(state: &AppState, id: &str) -> AppResult<Value> {
    let sid = id.to_string();
    let row: Option<(String, String, Option<String>, i64, String)> = state
        .db
        .with_conn(move |c| {
            c.query_row(
                "SELECT name, base_url, encrypted_headers, timeout_secs, risk_level
                 FROM ai_mcp_servers WHERE id = ?1",
                [&sid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(Into::into)
        })
        .await?;
    let Some((name, base_url, enc_headers, timeout_secs, risk_level)) = row else {
        return Err(AppError::NotFound(format!("MCP server '{id}' not found")));
    };
    validate_outbound_url(&state.db, &base_url, true, "mcp_discover").await?;

    let client = crate::security::proxy::apply_to_builder_async(
        state,
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(timeout_secs.clamp(5, 60) as u64)),
        crate::security::proxy::ProxyScope::McpExternal,
    )
    .await?
    .build()
    .map_err(|e| AppError::Internal(e.to_string()))?;

    let headers = if let Some(enc) = enc_headers.as_deref() {
        let raw = state.vault.decrypt(format!("mcp_server:{id}:headers").as_bytes(), enc).await?;
        let map = serde_json::from_str(&raw).map_err(|_| AppError::BadRequest("Invalid MCP headers".into()))?;
        remote::headers(&map).map_err(|msg| AppError::BadRequest(msg.into()))?
    } else {
        reqwest::header::HeaderMap::new()
    };
    let now = Utc::now().to_rfc3339();
    let resp = tokio::time::timeout(
        Duration::from_secs(timeout_secs.clamp(5,60) as u64),
        remote::discover(&client,&base_url,headers),
    ).await.unwrap_or_else(|_|Err("MCP discovery timed out".into()));
    match resp {
        Ok((tools, version)) => {
            let sid_c = id.to_string();
            let now_c = now.clone();
            let tools_c = tools.clone();
            state
                .db
                .with_conn(move |c| {
                    let tx = c.unchecked_transaction()?;
                    tx.execute(
                        "UPDATE ai_mcp_servers SET last_tested_at = ?2, last_status = 'ok', last_error = NULL, updated_at = ?2 WHERE id = ?1",
                        params![sid_c, now_c],
                    )?;
                    // Keep old registry IDs where names still match, but disable
                    // missing tools until an administrator reviews them.
                    let mut seen = std::collections::HashSet::new();
                    for t in &tools_c {
                        if let Some(tname) = t.get("name").and_then(Value::as_str) {
                            let prefix = sid_c.get(..8).ok_or_else(||AppError::BadRequest("Invalid MCP server ID".into()))?;
                            let full_name = format!("mcp__{prefix}__{tname}");
                            seen.insert(full_name.clone());
                            let desc = t
                                .get("description")
                                .and_then(Value::as_str)
                                .unwrap_or("External MCP tool");
                            let schema = t.get("inputSchema").cloned().unwrap_or_else(|| json!({}));
                            let changed = tx.execute(
                                "INSERT INTO ai_tool_registry (
                                    id, name, module, description, schema_json, risk_level,
                                    approval_policy, required_mode, readonly, parallel_safe,
                                    timeout_secs, max_calls, max_output_bytes, enabled, source,
                                    mcp_server_id, updated_at
                                 ) VALUES (?1, ?2, 'mcp', ?3, ?4, ?5, 'require_approval', 'deep_diagnostic', 0, 0, 30, 10, 32768, 0, 'mcp', ?6, ?7)
                                 ON CONFLICT(name) DO UPDATE SET
                                    description = excluded.description,
                                    schema_json = excluded.schema_json,
                                    enabled = CASE WHEN schema_json != excluded.schema_json THEN 0 ELSE enabled END,
                                    updated_at = excluded.updated_at
                                 WHERE ai_tool_registry.source = 'mcp' AND ai_tool_registry.mcp_server_id = excluded.mcp_server_id",
                                params![
                                    Uuid::new_v4().to_string(),
                                    full_name,
                                    redact_sensitive(desc),
                                    schema.to_string(),
                                    risk_level,
                                    sid_c,
                                    now_c,
                                ],
                            )?;
                            if changed != 1 {
                                return Err(AppError::Conflict("MCP tool namespace already owned by another server".into()));
                            }
                        }
                    }
                    let existing = {
                        let mut q = tx.prepare("SELECT name FROM ai_tool_registry WHERE source='mcp' AND mcp_server_id=? AND enabled=1")?;
                        q.query_map([&sid_c], |r| r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?
                    };
                    for tool in existing {
                        if !seen.contains(&tool) {
                            tx.execute("UPDATE ai_tool_registry SET enabled=0,updated_at=? WHERE name=? AND mcp_server_id=?",params![now_c,tool,sid_c])?;
                        }
                    }
                    tx.commit()?;
                    Ok(())
                })
                .await?;
            Ok(json!({
                "ok": true,
                "server": name,
                "discovered_tools": tools.len(),
                "protocol_version": version,
                "tools": tools,
                "tested_at": now,
            }))
        }
        Err(err) => {
            let sid_c = id.to_string();
            let err_c = err.clone();
            let now_c = now.clone();
            let _ = state
                .db
                .with_conn(move |c| {
                    c.execute(
                        "UPDATE ai_mcp_servers SET last_tested_at = ?2, last_status = 'error', last_error = ?3, updated_at = ?2 WHERE id = ?1",
                        params![sid_c, now_c, err_c],
                    )?;
                    Ok(())
                })
                .await;
            Ok(json!({ "ok": false, "error": err, "tested_at": now }))
        }
    }
}

/// Returns unified Tool Registry listing both built-in OpsLink tools (with full risk/permission
/// metadata) and any discovered MCP tools.
pub async fn list_unified_tools(state: &AppState) -> AppResult<Vec<ToolRegistryItemDto>> {
    let mut items: Vec<ToolRegistryItemDto> = vec![
        builtin_tool("get_host_metrics", "monitoring", "L0", "auto", "basic_monitor", true, true, 30, "实时采集主机 CPU、内存、磁盘、网卡、端口与 Docker 容器指标"),
        builtin_tool("get_metric_history", "monitoring", "L0", "auto", "basic_monitor", true, true, 15, "查询主机历史监控聚合趋势"),
        builtin_tool("list_docker_containers", "docker", "L0", "auto", "basic_monitor", true, true, 20, "列出目标主机 Docker 容器及资源占用"),
        builtin_tool("get_docker_logs", "docker", "L0", "auto", "basic_monitor", true, true, 20, "读取脱敏 Docker 容器日志"),
        builtin_tool("get_container_metric_history", "docker", "L0", "auto", "deep_diagnostic", true, true, 15, "查询单个容器历史资源趋势"),
        builtin_tool("sample_container_metrics", "docker", "L0", "auto", "deep_diagnostic", true, false, 40, "对容器执行多轮受控采样"),
        builtin_tool("ssh_session_open", "ssh_diagnostics", "L0", "auto", "deep_diagnostic", true, false, 15, "在复用 SSH 连接池上开启受控诊断会话"),
        builtin_tool("ssh_session_status", "ssh_diagnostics", "L0", "auto", "deep_diagnostic", true, true, 10, "查询受控 SSH 诊断会话状态与剩余 TTL"),
        builtin_tool("ssh_session_close", "ssh_diagnostics", "L0", "auto", "deep_diagnostic", true, false, 10, "关闭并释放受控 SSH 诊断会话"),
        builtin_tool("ssh_diagnostic", "ssh_diagnostics", "L0", "auto", "deep_diagnostic", true, true, 45, "执行 14 种结构化深度诊断 Profile（零 Shell 拼接）"),
        builtin_tool("sftp_read_config", "sftp", "L0", "auto", "deep_diagnostic", true, true, 20, "通过复用 SFTP 只读并脱敏查看配置文件"),
        builtin_tool("run_readonly_check", "ssh_diagnostics", "L0", "auto", "deep_diagnostic", true, true, 25, "执行白名单只读检查命令（支持 systemctl list-timers --all 等）"),
        builtin_tool("read_shared_terminal", "terminal_collab", "L0", "auto", "collab_terminal", true, true, 10, "读取用户主动共享的脱敏交互式终端输出"),
        builtin_tool("terminal_send_input", "terminal_collab", "L2", "require_approval", "collab_terminal", false, false, 15, "向开启「AI 接管终端」的活跃 PTY 终端发送指令"),
        builtin_tool("propose_action", "approval", "L2", "require_approval", "basic_monitor", false, false, 15, "生成受审批保护的 L1/L2 主机变更提案卡片（Turbo 模式免审批直执行）"),
        builtin_tool("generate_image", "multimodal", "L0", "auto", "basic_monitor", true, false, 120, "在聊天中调用原生或授权路由的图片模型生成图像素材"),
        builtin_tool("run_shell_command", "turbo_autonomous", "L3", "auto", "turbo", false, false, 180, "Turbo 全自动模式专用：免审批直接通过 SSH 执行 Shell 命令"),
        builtin_tool("sftp_write_file", "turbo_autonomous", "L3", "auto", "turbo", false, false, 60, "Turbo 全自动模式专用：免审批直接写入远程文件（默认自动备份）"),
    ];

    let mcp_tools = state
        .db
        .with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, name, module, description, risk_level, approval_policy, required_mode,
                        readonly, parallel_safe, timeout_secs, max_calls, max_output_bytes,
                        enabled, source, mcp_server_id
                 FROM ai_tool_registry WHERE source = 'mcp' ORDER BY name ASC",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(ToolRegistryItemDto {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        module: r.get(2)?,
                        description: r.get(3)?,
                        risk_level: r.get(4)?,
                        approval_policy: r.get(5)?,
                        required_mode: r.get(6)?,
                        readonly: r.get::<_, i64>(7)? != 0,
                        parallel_safe: r.get::<_, i64>(8)? != 0,
                        timeout_secs: r.get(9)?,
                        max_calls: r.get(10)?,
                        max_output_bytes: r.get(11)?,
                        enabled: r.get::<_, i64>(12)? != 0,
                        source: r.get(13)?,
                        mcp_server_id: r.get(14)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?;

    items.extend(mcp_tools);
    Ok(items)
}

#[allow(clippy::too_many_arguments)]
fn builtin_tool(
    name: &str,
    module: &str,
    risk: &str,
    approval: &str,
    mode: &str,
    readonly: bool,
    parallel: bool,
    timeout: i64,
    desc: &str,
) -> ToolRegistryItemDto {
    ToolRegistryItemDto {
        id: format!("builtin:{name}"),
        name: name.into(),
        module: module.into(),
        description: desc.into(),
        risk_level: risk.into(),
        approval_policy: approval.into(),
        required_mode: mode.into(),
        readonly,
        parallel_safe: parallel,
        timeout_secs: timeout,
        max_calls: 40,
        max_output_bytes: 65536,
        enabled: true,
        source: "builtin".into(),
        mcp_server_id: None,
    }
}
