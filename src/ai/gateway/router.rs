//! Smart Model Router & Scenario Default Model Management (Section 8).
//!
//! Supports 9 strategies (`manual`, `auto`, `cost_first`, `performance_first`, `speed_first`,
//! `privacy_first`, `provider_pinned`, `failover`, `local_first`), 11 scenario defaults,
//! and explicitly authorized cross-provider capability delegation (e.g. DeepSeek chat
//! delegating image generation to an authorized OpenAI or Gemini provider).

use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::registry::{RegisteredModelDto, list_models, resolve_model_profile};
use super::{CapabilityState, StructuredGatewayError};
use crate::db::Database;
use crate::db::models::ProviderType;
use crate::error::{AppError, AppResult};

pub const ALL_SCENARIOS: &[&str] = &[
    "chat",
    "ops",
    "reasoning",
    "coding",
    "vision",
    "image_gen",
    "image_edit",
    "file_analysis",
    "search",
    "summary",
    "embedding",
];

pub const ALL_STRATEGIES: &[&str] = &[
    "manual",
    "auto",
    "cost_first",
    "performance_first",
    "speed_first",
    "privacy_first",
    "provider_pinned",
    "failover",
    "local_first",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelRouteFallback {
    pub provider_id: String,
    pub model_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioRouteDto {
    pub scenario: String,
    pub strategy: String,
    pub primary_provider_id: Option<String>,
    pub primary_model_id: Option<String>,
    pub fallbacks: Vec<ModelRouteFallback>,
    pub allow_cross_provider: bool,
    pub sensitivity_max: String,
    pub updated_by: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertScenarioRouteRequest {
    pub scenario: String,
    pub strategy: String,
    pub primary_provider_id: Option<String>,
    pub primary_model_id: Option<String>,
    #[serde(default)]
    pub fallbacks: Vec<ModelRouteFallback>,
    #[serde(default)]
    pub allow_cross_provider: bool,
    pub sensitivity_max: Option<String>,
}

pub async fn list_scenario_routes(db: &Database) -> AppResult<Vec<ScenarioRouteDto>> {
    let saved = db
        .with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT scenario, strategy, primary_provider_id, primary_model_id,
                        fallback_json, allow_cross_provider, sensitivity_max, updated_by, updated_at
                 FROM ai_model_routes",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    let fb_s: String = r.get(4)?;
                    Ok(ScenarioRouteDto {
                        scenario: r.get(0)?,
                        strategy: r.get(1)?,
                        primary_provider_id: r.get(2)?,
                        primary_model_id: r.get(3)?,
                        fallbacks: serde_json::from_str(&fb_s).unwrap_or_default(),
                        allow_cross_provider: r.get::<_, i64>(5)? != 0,
                        sensitivity_max: r.get(6)?,
                        updated_by: r.get(7)?,
                        updated_at: r.get(8)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?;

    let mut out = Vec::with_capacity(ALL_SCENARIOS.len());
    for &sc in ALL_SCENARIOS {
        if let Some(found) = saved.iter().find(|r| r.scenario == sc) {
            out.push(found.clone());
        } else {
            out.push(ScenarioRouteDto {
                scenario: sc.to_string(),
                strategy: "manual".to_string(),
                primary_provider_id: None,
                primary_model_id: None,
                fallbacks: Vec::new(),
                allow_cross_provider: false,
                sensitivity_max: "internal".to_string(),
                updated_by: None,
                updated_at: None,
            });
        }
    }
    Ok(out)
}

pub async fn upsert_scenario_route(
    db: &Database,
    actor: &str,
    req: UpsertScenarioRouteRequest,
) -> AppResult<ScenarioRouteDto> {
    let scenario = req.scenario.trim().to_ascii_lowercase();
    if !ALL_SCENARIOS.contains(&scenario.as_str()) {
        return Err(AppError::BadRequest(format!("Unknown routing scenario '{scenario}'")));
    }
    let strategy = req.strategy.trim().to_ascii_lowercase();
    if !ALL_STRATEGIES.contains(&strategy.as_str()) {
        return Err(AppError::BadRequest(format!("Unknown routing strategy '{strategy}'")));
    }
    let sens = req
        .sensitivity_max
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "public" | "internal" | "restricted"))
        .unwrap_or_else(|| "internal".into());
    let fb_json = serde_json::to_string(&req.fallbacks)?;
    let now = Utc::now().to_rfc3339();
    let actor_s = actor.to_string();

    let dto = ScenarioRouteDto {
        scenario: scenario.clone(),
        strategy: strategy.clone(),
        primary_provider_id: req.primary_provider_id.clone(),
        primary_model_id: req.primary_model_id.clone(),
        fallbacks: req.fallbacks,
        allow_cross_provider: req.allow_cross_provider,
        sensitivity_max: sens.clone(),
        updated_by: Some(actor_s.clone()),
        updated_at: Some(now.clone()),
    };

    db.with_conn(move |c| {
        c.execute(
            "INSERT INTO ai_model_routes (
                scenario, strategy, primary_provider_id, primary_model_id, fallback_json,
                allow_cross_provider, sensitivity_max, updated_by, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(scenario) DO UPDATE SET
                strategy = excluded.strategy,
                primary_provider_id = excluded.primary_provider_id,
                primary_model_id = excluded.primary_model_id,
                fallback_json = excluded.fallback_json,
                allow_cross_provider = excluded.allow_cross_provider,
                sensitivity_max = excluded.sensitivity_max,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at",
            params![
                scenario,
                strategy,
                req.primary_provider_id,
                req.primary_model_id,
                fb_json,
                i64::from(req.allow_cross_provider),
                sens,
                actor_s,
                now,
            ],
        )?;
        Ok(())
    })
    .await?;

    Ok(dto)
}

/// Resolves an authorized `(provider_id, model_id)` for a required capability (e.g. `image_generation`
/// or `vision`), respecting same-provider automatic selection and explicit cross-provider authorization.
pub async fn resolve_delegate_for_capability(
    db: &Database,
    current_provider_id: &str,
    current_provider_type: ProviderType,
    current_model_id: &str,
    scenario: &str,
    required_capability: &str,
) -> Result<(String, String, bool), StructuredGatewayError> {
    let sc = scenario.to_string();
    let route: Option<(String, Option<String>, Option<String>, bool)> = db
        .with_conn(move |c| {
            c.query_row(
                "SELECT strategy, primary_provider_id, primary_model_id, allow_cross_provider
                 FROM ai_model_routes WHERE scenario = ?1",
                [sc],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get::<_, i64>(3)? != 0,
                    ))
                },
            )
            .optional()
            .map_err(Into::into)
        })
        .await
        .ok()
        .flatten();

    // 1. Check if current model directly supports the capability (DB override > synced > builtin catalog)
    let (_, cur_caps, _) =
        resolve_model_profile(db, current_provider_id, current_provider_type, current_model_id)
            .await;
    if cur_caps
        .get(required_capability)
        .is_some_and(|c| c.state == CapabilityState::Supported)
    {
        return Ok((
            current_provider_id.to_string(),
            current_model_id.to_string(),
            false,
        ));
    }

    let all_models = list_models(db, None).await.unwrap_or_default();

    // 2. Check configured scenario route (same provider or explicitly authorized cross-provider delegation!)
    if let Some((strategy, pri_pid, pri_mid, allow_cross)) = route {
        if let (Some(pid), Some(mid)) = (pri_pid, pri_mid)
            && (pid == current_provider_id || allow_cross)
        {
            let delegated = pid != current_provider_id;
            return Ok((pid, mid, delegated));
        }
        if allow_cross {
            let mut eligible: Vec<&RegisteredModelDto> = all_models
                .iter()
                .filter(|m| {
                    m.enabled
                        && m.capabilities
                            .get(required_capability)
                            .is_some_and(|c| c.state == CapabilityState::Supported)
                })
                .collect();
            match strategy.as_str() {
                "cost_first" => eligible.sort_by(|a, b| {
                    let pa = a.price.as_ref().map(|p| p.input_price + p.output_price).unwrap_or(999.0);
                    let pb = b.price.as_ref().map(|p| p.input_price + p.output_price).unwrap_or(999.0);
                    pa.total_cmp(&pb)
                }),
                "local_first" | "privacy_first" => {
                    eligible.sort_by_key(|m| if m.provider_type.is_local_provider() { 0 } else { 1 });
                }
                _ => eligible.sort_by_key(|m| m.priority),
            }
            if let Some(best) = eligible.first() {
                return Ok((
                    best.provider_id.clone(),
                    best.model_id.clone(),
                    best.provider_id != current_provider_id,
                ));
            }
        }
    }

    // 3. Same-provider automatic capability routing (zero cross-provider data sharing!)
    let mut same_provider_eligible: Vec<&RegisteredModelDto> = all_models
        .iter()
        .filter(|m| {
            m.provider_id == current_provider_id
                && m.enabled
                && m.capabilities
                    .get(required_capability)
                    .is_some_and(|c| c.state == CapabilityState::Supported)
        })
        .collect();
    same_provider_eligible.sort_by_key(|m| {
        let lower = m.model_id.to_ascii_lowercase();
        let pref = if lower.contains("nano-banana") || lower.contains("gpt-image") || (lower.contains("gemini") && lower.contains("image")) {
            0
        } else if lower.contains("imagen") || lower.contains("dall-e") {
            1
        } else {
            2
        };
        (pref, m.priority)
    });
    if let Some(best) = same_provider_eligible.first() {
        return Ok((current_provider_id.to_string(), best.model_id.clone(), false));
    }

    // 4. Official same-provider default image model when provider hasn't synced models yet
    // (Same API key & same vendor — zero cross-provider sharing. Never applies to Anthropic/DeepSeek/Ollama.)
    if matches!(required_capability, "image_generation" | "image_edit") {
        match current_provider_type {
            ProviderType::Gemini => {
                return Ok((
                    current_provider_id.to_string(),
                    "gemini-2.5-flash-image-preview".to_string(),
                    false,
                ));
            }
            ProviderType::Openai => {
                return Ok((
                    current_provider_id.to_string(),
                    "gpt-image-1".to_string(),
                    false,
                ));
            }
            _ => {}
        }
    }

    Err(StructuredGatewayError::capability_not_supported(
        current_model_id,
        required_capability,
    ))
}

/// Evaluates whether a route fallback candidate is safe to use (never replays after partial text
/// or side-effecting tool execution).
pub fn failover_safe(partial_len: usize, executed_side_effects: bool) -> bool {
    partial_len == 0 && !executed_side_effects
}

pub fn scenario_labels() -> Value {
    serde_json::json!([
        { "id": "chat", "zh": "普通对话", "en": "General Chat" },
        { "id": "ops", "zh": "智能运维 Agent", "en": "Ops Agent" },
        { "id": "reasoning", "zh": "深度推理", "en": "Deep Reasoning" },
        { "id": "coding", "zh": "编程助手", "en": "Coding" },
        { "id": "vision", "zh": "图片识别/视觉", "en": "Vision" },
        { "id": "image_gen", "zh": "AI 图片生成", "en": "Image Generation" },
        { "id": "image_edit", "zh": "AI 图片编辑", "en": "Image Editing" },
        { "id": "file_analysis", "zh": "文档与日志分析", "en": "File Analysis" },
        { "id": "search", "zh": "联网搜索", "en": "Web Search" },
        { "id": "summary", "zh": "上下文摘要", "en": "Summary" },
        { "id": "embedding", "zh": "向量 Embedding", "en": "Embedding" }
    ])
}
