//! Versioned Prompt Template Management Center (Section 15) & User Preferences / Long-Term Memory (Section 12).
//!
//! Security guarantees:
//! - Custom prompt templates can NEVER override platform security boundaries, RBAC, or L1 approval gates.
//! - Long-term memory strictly rejects API keys, private keys, passwords, Bearer tokens, and cookies.

use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::ai::redactor::redact_sensitive;
use crate::db::Database;
use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptTemplateDto {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub category: String,
    pub content: String,
    pub variables: Vec<String>,
    pub version: i64,
    pub is_active: bool,
    pub enabled: bool,
    pub updated_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertPromptRequest {
    pub slug: String,
    pub name: String,
    pub category: String,
    pub content: String,
    #[serde(default)]
    pub variables: Vec<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryItem {
    pub id: String,
    pub key: String,
    pub value: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPreferencesDto {
    pub username: String,
    pub preferred_provider_id: Option<String>,
    pub preferred_model_id: Option<String>,
    pub language: String,
    pub currency: String,
    pub memory_enabled: bool,
    pub memory_items: Vec<MemoryItem>,
    pub custom_settings: Value,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateUserPreferencesRequest {
    pub preferred_provider_id: Option<String>,
    pub preferred_model_id: Option<String>,
    pub language: Option<String>,
    pub currency: Option<String>,
    pub memory_enabled: Option<bool>,
    pub memory_items: Option<Vec<MemoryItem>>,
    pub custom_settings: Option<Value>,
}

fn builtin_prompt_defaults() -> Vec<PromptTemplateDto> {
    let ts = "2026-12-18T00:00:00Z".to_string();
    vec![
        PromptTemplateDto {
            id: "builtin-global-system".into(),
            slug: "global_system".into(),
            name: "全局系统提示词".into(),
            category: "global_system".into(),
            content: "你是 OpsLink 智能运维与工程协同平台 AI Copilot。回答应简洁、严谨、基于实测数据与工具证据，不捏造状态或指标。".into(),
            variables: vec!["user".into(), "language".into()],
            version: 1,
            is_active: true,
            enabled: true,
            updated_by: Some("system".into()),
            created_at: ts.clone(),
            updated_at: ts.clone(),
        },
        PromptTemplateDto {
            id: "builtin-ops-agent".into(),
            slug: "ops_agent".into(),
            name: "Linux 运维 Agent 提示词".into(),
            category: "ops_agent".into(),
            content: "面向 Linux / Docker / HAProxy / Nginx 排障：优先通过结构化只读工具取证（指标、cgroup、进程 RSS/PSS、配置校验、日志），区分实测事实与假设；非 Turbo 模式下所有主机变更必须提供回滚方案并等待审批。".into(),
            variables: vec!["hosts".into()],
            version: 1,
            is_active: true,
            enabled: true,
            updated_by: Some("system".into()),
            created_at: ts.clone(),
            updated_at: ts.clone(),
        },
        PromptTemplateDto {
            id: "builtin-terminal-copilot".into(),
            slug: "troubleshooting".into(),
            name: "终端实时排障助手提示词".into(),
            category: "troubleshooting".into(),
            content: "结合用户当前终端屏幕输出分析报错原因，给出精确可执行的排查命令；仅在用户明确开启「AI 接管终端」后才直接向 PTY 发送指令。".into(),
            variables: vec!["host".into(), "terminal_tail".into()],
            version: 1,
            is_active: true,
            enabled: true,
            updated_by: Some("system".into()),
            created_at: ts.clone(),
            updated_at: ts.clone(),
        },
        PromptTemplateDto {
            id: "builtin-image-gen".into(),
            slug: "image_gen".into(),
            name: "AI 绘图提示词优化模板".into(),
            category: "image_gen".into(),
            content: "将用户的简要绘图描述扩写为构图清晰、光影准确、风格一致的高质量图像生成提示词，保留关键技术与视觉要素。".into(),
            variables: vec!["prompt".into(), "style".into()],
            version: 1,
            is_active: true,
            enabled: true,
            updated_by: Some("system".into()),
            created_at: ts.clone(),
            updated_at: ts,
        },
    ]
}

pub async fn list_prompts(db: &Database) -> AppResult<Vec<PromptTemplateDto>> {
    let saved = db
        .with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, slug, name, category, content, variables_json, version,
                        is_active, enabled, updated_by, created_at, updated_at
                 FROM ai_prompt_templates
                 ORDER BY slug ASC, version DESC",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    let vars_s: String = r.get(5)?;
                    Ok(PromptTemplateDto {
                        id: r.get(0)?,
                        slug: r.get(1)?,
                        name: r.get(2)?,
                        category: r.get(3)?,
                        content: r.get(4)?,
                        variables: serde_json::from_str(&vars_s).unwrap_or_default(),
                        version: r.get(6)?,
                        is_active: r.get::<_, i64>(7)? != 0,
                        enabled: r.get::<_, i64>(8)? != 0,
                        updated_by: r.get(9)?,
                        created_at: r.get(10)?,
                        updated_at: r.get(11)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?;

    let mut out = saved;
    for def in builtin_prompt_defaults() {
        if !out.iter().any(|p| p.slug == def.slug) {
            out.push(def);
        }
    }
    Ok(out)
}

pub async fn upsert_prompt_version(
    db: &Database,
    actor: &str,
    req: UpsertPromptRequest,
) -> AppResult<PromptTemplateDto> {
    let slug = req.slug.trim().to_ascii_lowercase();
    if slug.is_empty()
        || slug.len() > 64
        || !slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err(AppError::BadRequest("Invalid prompt slug".into()));
    }
    if req.content.trim().is_empty() || req.content.len() > 16_384 {
        return Err(AppError::BadRequest("Prompt content must be 1..16384 chars".into()));
    }
    if !matches!(
        req.category.as_str(),
        "global_system"
            | "ops_agent"
            | "general_chat"
            | "image_gen"
            | "image_analysis"
            | "log_analysis"
            | "troubleshooting"
            | "coding"
            | "custom"
    ) {
        return Err(AppError::BadRequest("Invalid prompt category".into()));
    }
    let vars_json = serde_json::to_string(&req.variables)?;
    let now = Utc::now().to_rfc3339();
    let actor_s = actor.to_string();
    let enabled = req.enabled.unwrap_or(true);

    db.with_conn(move |c| {
        let tx = c.unchecked_transaction()?;
        let next_ver: i64 = tx.query_row(
            "SELECT COALESCE(MAX(version), 0) + 1 FROM ai_prompt_templates WHERE slug = ?1",
            [&slug],
            |r| r.get(0),
        )?;
        tx.execute(
            "UPDATE ai_prompt_templates SET is_active = 0 WHERE slug = ?1",
            [&slug],
        )?;
        let id = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO ai_prompt_templates (
                id, slug, name, category, content, variables_json, version,
                is_active, enabled, updated_by, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9, ?10, ?10)",
            params![
                id,
                slug,
                req.name.trim(),
                req.category,
                req.content.trim(),
                vars_json,
                next_ver,
                i64::from(enabled),
                actor_s,
                now,
            ],
        )?;
        tx.commit()?;
        Ok(PromptTemplateDto {
            id,
            slug,
            name: req.name.trim().to_string(),
            category: req.category,
            content: req.content.trim().to_string(),
            variables: req.variables,
            version: next_ver,
            is_active: true,
            enabled,
            updated_by: Some(actor_s),
            created_at: now.clone(),
            updated_at: now,
        })
    })
    .await
}

pub async fn restore_prompt_version(db: &Database, id: &str) -> AppResult<bool> {
    let pid = id.to_string();
    let now = Utc::now().to_rfc3339();
    db.with_conn(move |c| {
        let slug: Option<String> = c
            .query_row(
                "SELECT slug FROM ai_prompt_templates WHERE id = ?1",
                [&pid],
                |r| r.get(0),
            )
            .optional()?;
        let Some(slug) = slug else {
            return Ok(false);
        };
        let tx = c.unchecked_transaction()?;
        tx.execute(
            "UPDATE ai_prompt_templates SET is_active = 0 WHERE slug = ?1",
            [&slug],
        )?;
        tx.execute(
            "UPDATE ai_prompt_templates SET is_active = 1, enabled = 1, updated_at = ?2 WHERE id = ?1",
            params![pid, now],
        )?;
        tx.commit()?;
        Ok(true)
    })
    .await
}

pub async fn active_custom_prompt_suffix(db: &Database, categories: &[&str]) -> String {
    let cats: Vec<String> = categories.iter().map(|s| s.to_string()).collect();
    db.with_conn(move |c| {
        let mut stmt = c.prepare(
            "SELECT category, content FROM ai_prompt_templates WHERE is_active = 1 AND enabled = 1",
        )?;
        let rows: Vec<(String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        let matched: Vec<String> = rows
            .into_iter()
            .filter(|(cat, _)| cats.contains(cat))
            .map(|(_, content)| content)
            .collect();
        Ok(matched.join("\n"))
    })
    .await
    .unwrap_or_default()
}

pub async fn get_user_preferences(db: &Database, username: &str) -> AppResult<UserPreferencesDto> {
    let u = username.to_string();
    let row = db
        .with_conn(move |c| {
            c.query_row(
                "SELECT username, preferred_provider_id, preferred_model_id, language,
                        currency, memory_enabled, memory_items_json, custom_settings_json, updated_at
                 FROM ai_user_preferences WHERE username = ?1",
                [&u],
                |r| {
                    let mem_s: String = r.get(6)?;
                    let set_s: String = r.get(7)?;
                    Ok(UserPreferencesDto {
                        username: r.get(0)?,
                        preferred_provider_id: r.get(1)?,
                        preferred_model_id: r.get(2)?,
                        language: r.get(3)?,
                        currency: r.get(4)?,
                        memory_enabled: r.get::<_, i64>(5)? != 0,
                        memory_items: serde_json::from_str(&mem_s).unwrap_or_default(),
                        custom_settings: serde_json::from_str(&set_s).unwrap_or_else(|_| json!({})),
                        updated_at: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
        })
        .await?;

    Ok(row.unwrap_or_else(|| UserPreferencesDto {
        username: username.to_string(),
        preferred_provider_id: None,
        preferred_model_id: None,
        language: "zh".into(),
        currency: "USD".into(),
        memory_enabled: true,
        memory_items: Vec::new(),
        custom_settings: json!({}),
        updated_at: Utc::now().to_rfc3339(),
    }))
}

pub async fn save_user_preferences(
    db: &Database,
    username: &str,
    req: UpdateUserPreferencesRequest,
) -> AppResult<UserPreferencesDto> {
    let mut current = get_user_preferences(db, username).await?;
    if let Some(pid) = req.preferred_provider_id {
        current.preferred_provider_id = if pid.trim().is_empty() { None } else { Some(pid) };
    }
    if let Some(mid) = req.preferred_model_id {
        current.preferred_model_id = if mid.trim().is_empty() { None } else { Some(mid) };
    }
    if let Some(lang) = req.language {
        current.language = if lang == "en" { "en".into() } else { "zh".into() };
    }
    if let Some(curr) = req.currency {
        current.currency = if curr.eq_ignore_ascii_case("CNY") {
            "CNY".into()
        } else {
            "USD".into()
        };
    }
    if let Some(me) = req.memory_enabled {
        current.memory_enabled = me;
    }
    if let Some(items) = req.memory_items {
        // Strict secret scrubber: NEVER permit saving API keys, passwords, PEMs, or tokens into memory!
        let mut clean_items = Vec::new();
        for mut item in items.into_iter().take(50) {
            let combined = format!("{} {}", item.key, item.value);
            if redact_sensitive(&combined) != combined {
                return Err(AppError::BadRequest(
                    "长期记忆禁止存储 API Key、密码、私钥或会话令牌等敏感凭证".into(),
                ));
            }
            if item.id.trim().is_empty() {
                item.id = Uuid::new_v4().to_string();
            }
            item.key = item.key.trim().chars().take(80).collect();
            item.value = item.value.trim().chars().take(500).collect();
            item.updated_at = Utc::now().to_rfc3339();
            if !item.key.is_empty() && !item.value.is_empty() {
                clean_items.push(item);
            }
        }
        current.memory_items = clean_items;
    }
    if let Some(cs) = req.custom_settings {
        current.custom_settings = cs;
    }
    current.updated_at = Utc::now().to_rfc3339();

    let saved = current.clone();
    let mem_json = serde_json::to_string(&saved.memory_items)?;
    let set_json = saved.custom_settings.to_string();
    db.with_conn(move |c| {
        c.execute(
            "INSERT INTO ai_user_preferences (
                username, preferred_provider_id, preferred_model_id, language,
                currency, memory_enabled, memory_items_json, custom_settings_json, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(username) DO UPDATE SET
                preferred_provider_id = excluded.preferred_provider_id,
                preferred_model_id = excluded.preferred_model_id,
                language = excluded.language,
                currency = excluded.currency,
                memory_enabled = excluded.memory_enabled,
                memory_items_json = excluded.memory_items_json,
                custom_settings_json = excluded.custom_settings_json,
                updated_at = excluded.updated_at",
            params![
                saved.username,
                saved.preferred_provider_id,
                saved.preferred_model_id,
                saved.language,
                saved.currency,
                i64::from(saved.memory_enabled),
                mem_json,
                set_json,
                saved.updated_at,
            ],
        )?;
        Ok(())
    })
    .await?;

    Ok(current)
}
