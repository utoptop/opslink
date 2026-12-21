//! Async AI Image Generation & Editing Service (Section 5).
//!
//! Real protocol adapters for:
//! - OpenAI Images API (`/v1/images/generations` & `/v1/images/edits` — GPT Image / DALL-E)
//! - Google Gemini Native Image Generation (`responseModalities: ["TEXT", "IMAGE"]`) & Imagen (`:predict`)
//! - OpenAI-compatible image providers (Seedream, Wanx-compat, CogView, xAI Grok Image, SiliconFlow, New API, One API)
//!
//! Unsupported providers/models strictly return `CAPABILITY_NOT_SUPPORTED` (never faked).

use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::assets::{AssetDto, fetch_remote_image_safe, load_asset_bytes, store_asset};
use super::registry::resolve_model_profile;
use super::budgets;
use super::{CapabilityState, StructuredGatewayError};
use crate::ai::providers::{gemini_root, openai_root};
use crate::ai::proxy::build_http_client;
use crate::db::models::{AiProviderRecord, ProviderType};
use crate::error::{AppError, AppResult};
use crate::state::AppState;

static ACTIVE_IMAGE_TASKS: LazyLock<RwLock<HashMap<String, CancellationToken>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageMode {
    Auto,
    Square,
    Landscape,
    Portrait,
}

impl ImageMode {
    pub fn arguments(self, prompt: &str) -> Value {
        let (size, ratio) = match self {
            Self::Auto => return json!({ "prompt": prompt }),
            Self::Square => ("1024x1024", "1:1"),
            Self::Landscape => ("1536x1024", "3:2"),
            Self::Portrait => ("1024x1536", "2:3"),
        };
        json!({"prompt": prompt, "size": size, "aspect_ratio": ratio})
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateImageTaskRequest {
    pub provider_id: String,
    pub model_id: Option<String>,
    pub session_id: Option<String>,
    pub task_kind: Option<String>, // text_to_image | image_to_image | image_edit
    pub prompt: String,
    pub size: Option<String>,
    pub aspect_ratio: Option<String>,
    pub count: Option<u8>,
    pub quality: Option<String>,
    pub output_format: Option<String>,
    pub background: Option<String>, // transparent | opaque | auto
    pub style: Option<String>,
    pub seed: Option<i64>,
    #[serde(default)]
    pub source_asset_ids: Vec<String>,
    #[serde(default)]
    pub sync_wait: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImageTaskDto {
    pub id: String,
    pub owner: String,
    pub session_id: Option<String>,
    pub provider_id: String,
    pub model_id: String,
    pub task_kind: String,
    pub prompt: String,
    pub revised_prompt: Option<String>,
    pub params: Value,
    pub source_asset_ids: Vec<String>,
    pub result_asset_ids: Vec<String>,
    pub assets: Vec<AssetDto>,
    pub status: String,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub cost: Option<f64>,
    pub currency: String,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub created_at: String,
}

pub async fn start_image_task(
    state: AppState,
    owner: String,
    req: CreateImageTaskRequest,
) -> AppResult<ImageTaskDto> {
    start_linked_image_task(state, owner, req, None).await
}

pub struct ChatTurn {
    pub id: String,
    pub direct: bool,
    pub cancel: CancellationToken,
}

/// A single explicit image turn reuses its chat ID. Never charge a second time
/// when an interrupted chat is resumed after the image provider was contacted.
pub async fn start_linked_image_task(
    state: AppState,
    owner: String,
    req: CreateImageTaskRequest,
    parent: Option<ChatTurn>,
) -> AppResult<ImageTaskDto> {
    let chat_turn = parent.as_ref().filter(|p| p.direct).map(|p| p.id.clone());
    if let Some(id) = chat_turn.as_deref() {
        match get_image_task(&state, &owner, id).await {
            Ok(task) if task.session_id == req.session_id => {
                if matches!(task.status.as_str(), "pending" | "running") {
                    return Err(AppError::BadRequest("上次图片请求的结果尚未确认，未自动重发".into()));
                }
                return Ok(task);
            }
            Ok(_) => return Err(AppError::BadRequest("Image session mismatch".into())),
            Err(AppError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
    }
    let prompt = req.prompt.trim().to_string();
    if prompt.is_empty() || prompt.len() > 8000 {
        return Err(AppError::BadRequest(
            "Image prompt must be 1..8000 characters".into(),
        ));
    }
    let provider = state
        .db
        .get_ai_provider(req.provider_id.clone())
        .await?
        .ok_or_else(|| AppError::NotFound(format!("AI provider '{}' not found", req.provider_id)))?;
    if !provider.enabled {
        return Err(AppError::BadRequest("Selected AI provider is disabled".into()));
    }
    let model_id = req
        .model_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&provider.model)
        .to_string();

    let task_kind = match req.task_kind.as_deref().unwrap_or("text_to_image") {
        "image_to_image" => "image_to_image",
        "image_edit" => "image_edit",
        _ => {
            if !req.source_asset_ids.is_empty() {
                "image_edit"
            } else {
                "text_to_image"
            }
        }
    };

    // Strict capability verification — never fake image support on Anthropic/DeepSeek/Ollama or non-image models.
    if matches!(
        provider.provider_type,
        ProviderType::Anthropic | ProviderType::Deepseek | ProviderType::Ollama | ProviderType::AwsBedrock
    ) {
        return Err(
            StructuredGatewayError::capability_not_supported(&model_id, "image_generation")
                .into_app_error(),
        );
    }
    let (_, caps, price) =
        resolve_model_profile(&state.db, &provider.id, provider.provider_type, &model_id).await;
    let req_cap = if task_kind == "text_to_image" {
        "image_generation"
    } else {
        "image_edit"
    };
    if caps.get(req_cap).map(|c| c.state) == Some(CapabilityState::Unsupported) {
        return Err(
            StructuredGatewayError::capability_not_supported(&model_id, req_cap).into_app_error(),
        );
    }

    let count = req.count.unwrap_or(1).clamp(1, 4);
    let params = json!({
        "size": req.size,
        "aspect_ratio": req.aspect_ratio,
        "count": count,
        "quality": req.quality,
        "output_format": req.output_format,
        "background": req.background,
        "style": req.style,
        "seed": req.seed,
    });

    let task_id = chat_turn.unwrap_or_else(|| Uuid::new_v4().to_string());
    let now = Utc::now().to_rfc3339();
    let est_cost = price
        .as_ref()
        .and_then(|p| p.image_price)
        .map(|unit| unit * f64::from(count));
    let currency = price
        .as_ref()
        .map(|p| p.currency.clone())
        .unwrap_or_else(|| "USD".into());

    let budget = if let Some(turn) = parent.as_ref() {
        let policy = budgets::effective_task_policy(&state.db).await;
        let task_limit = crate::config::value("OPSLINK_AGENT_COST_BUDGET")
            .ok().and_then(|s| s.parse::<f64>().ok())
            .or_else(|| policy.and_then(|p| p.max_cost))
            .filter(|n| *n > 0.);
        if let Some(limit) = task_limit {
            let chat = turn.id.clone();
            let used = state.db.with_conn(move |c| {
                Ok(c.query_row("SELECT coalesce(cost,0) FROM ai_tasks WHERE id=?", [chat], |r| r.get::<_, f64>(0))?)
            }).await?;
            if currency != "USD" || est_cost.is_none_or(|cost| used + cost > limit) {
                return Err(AppError::BadRequest("预算不足或缺少图片单价，已停止生成".into()));
            }
        }
        let (reserved, _) = budgets::reserve_turn_budget(
            &state.db, &turn.id, req.session_id.as_deref().unwrap_or_default(), &owner,
            &provider.id, &model_id, 0, est_cost.unwrap_or_default(),
        ).await.map_err(StructuredGatewayError::into_app_error)?;
        Some(reserved)
    } else {
        None
    };

    let tid_c = task_id.clone();
    let owner_c = owner.clone();
    let sid_c = req.session_id.clone();
    let pid_c = provider.id.clone();
    let mid_c = model_id.clone();
    let kind_c = task_kind.to_string();
    let prompt_c = prompt.clone();
    let params_str = params.to_string();
    let src_json = serde_json::to_string(&req.source_asset_ids)?;
    let curr_c = currency.clone();
    let now_c = now.clone();

    let inserted = state
        .db
        .with_conn(move |c| {
            c.execute(
                "INSERT INTO ai_generation_tasks (
                    id, owner, session_id, provider_id, model_id, task_kind, prompt,
                    params_json, source_asset_ids_json, result_asset_ids_json, status,
                    cost, currency, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, '[]', 'pending', ?10, ?11, ?12)",
                params![
                    tid_c, owner_c, sid_c, pid_c, mid_c, kind_c, prompt_c, params_str, src_json,
                    est_cost, curr_c, now_c
                ],
            )?;
            Ok(())
        })
        .await;
    if let Err(err) = inserted {
        if let Some(budget) = &budget {
            budgets::release_reservation(&state.db, budget).await;
        }
        return Err(err);
    }

    let cancel = parent.as_ref().map(|p| p.cancel.clone()).unwrap_or_default();
    ACTIVE_IMAGE_TASKS
        .write()
        .await
        .insert(task_id.clone(), cancel.clone());

    let st_bg = state.clone();
    let tid_bg = task_id.clone();
    let owner_bg = owner.clone();
    let handle = tokio::spawn(async move {
        let started = std::time::Instant::now();
        let metering = parent.map(|turn| {
            (turn.id, tid_bg.clone(), provider.id.clone(), model_id.clone(),
             st_bg.db.clone(), provider.provider_type.as_str().to_string())
        });
        execute_image_task_bg(
            st_bg,
            tid_bg,
            owner_bg,
            provider,
            model_id,
            task_kind.to_string(),
            prompt,
            params,
            req.source_asset_ids,
            req.session_id,
            cancel,
        )
        .await;
        if let Some((chat, generation, provider, model, db, kind)) = metering {
            let duration = started.elapsed().as_millis() as i64;
            let recorded = db.with_conn(move |c| {
                let tx = c.unchecked_transaction()?;
                let (status, charge) = tx.query_row(
                    "SELECT status, CASE WHEN status = 'succeeded' AND currency='USD' THEN cost END
                     FROM ai_generation_tasks WHERE id=?",
                    [&generation], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<f64>>(1)?))
                )?;
                let ok = status == "succeeded";
                let meta = json!({"protocol":"image","image_task":generation,"cost_source":"estimated"});
                tx.execute(
                    "INSERT INTO ai_usage_records(task_id,provider,model,estimate,charge,duration_ms,ok,metadata)
                     VALUES(?,?,?,0,?,?,?,?)",
                    params![chat,provider,model,charge,duration,ok,meta.to_string()],
                )?;
                tx.execute(
                    "INSERT INTO ai_request_logs(id, trace_id, actor, session_id, task_id, provider_id,
                     provider_type, model_id, operation, status, cost, duration_ms, created_at)
                     SELECT ?, ?, actor, session_id, id, ?, ?, ?, 'image', ?, ?, ?, ? FROM ai_tasks WHERE id=?",
                    params![generation,generation,provider,kind,model,if ok {"ok"} else {"error"},
                            charge,duration,Utc::now().to_rfc3339(), chat],
                )?;
                if let Some(cost) = charge {
                    tx.execute("UPDATE ai_tasks SET cost=coalesce(cost,0)+? WHERE id=?",params![cost, chat])?;
                }
                tx.commit()?;
                Ok((ok,charge))
            }).await.inspect_err(|_| tracing::warn!("Failed recording image usage"));
            if let Some(budget) = budget {
                if let Ok((true, charge)) = recorded {
                    budgets::settle_reservation(&db, &budget, 0, charge.unwrap_or_default()).await;
                } else {
                    budgets::release_reservation(&db, &budget).await;
                }
            }
        }
    });

    if req.sync_wait {
        // The worker already enforces the configured upstream timeout. Returning
        // earlier loses late assets on successful requests lasting over 120s.
        handle.await.map_err(|_| AppError::Upstream("Image worker interrupted".into()))?;
    }

    get_image_task(&state, &owner, &task_id).await
}

#[allow(clippy::too_many_arguments)]
async fn execute_image_task_bg(
    state: AppState,
    task_id: String,
    owner: String,
    provider: AiProviderRecord,
    model_id: String,
    task_kind: String,
    prompt: String,
    params: Value,
    source_asset_ids: Vec<String>,
    session_id: Option<String>,
    cancel: CancellationToken,
) {
    let started_at = Utc::now().to_rfc3339();
    let tid_run = task_id.clone();
    let _ = state
        .db
        .with_conn(move |c| {
            c.execute(
                "UPDATE ai_generation_tasks SET status = 'running', started_at = ?2 WHERE id = ?1 AND status = 'pending'",
                params![tid_run, started_at],
            )?;
            Ok(())
        })
        .await;

    let outcome = tokio::select! {
        biased;
        _ = cancel.cancelled() => Err((Some("CANCELLED".to_string()), "Task cancelled by user".to_string())),
        res = tokio::time::timeout(
            Duration::from_secs(provider.timeout_secs.clamp(30, 240)),
            run_provider_image_call(&state, &owner, &provider, &model_id, &task_kind, &prompt, &params, &source_asset_ids, session_id.as_deref()),
        ) => match res {
            Ok(Ok(ok)) => Ok(ok),
            Ok(Err(e)) => Err((Some(e.code().to_string()), e.to_string())),
            Err(_) => Err((Some("TIMEOUT".to_string()), "Image generation timed out".to_string())),
        }
    };

    ACTIVE_IMAGE_TASKS.write().await.remove(&task_id);
    let completed_at = Utc::now().to_rfc3339();

    match outcome {
        Ok((revised_prompt, asset_ids)) => {
            let ids_json = serde_json::to_string(&asset_ids).unwrap_or_else(|_| "[]".into());
            let tid_c = task_id.clone();
            let _ = state
                .db
                .with_conn(move |c| {
                    c.execute(
                        "UPDATE ai_generation_tasks
                         SET status = 'succeeded', revised_prompt = ?2, result_asset_ids_json = ?3, completed_at = ?4
                         WHERE id = ?1 AND status = 'running'",
                        params![tid_c, revised_prompt, ids_json, completed_at],
                    )?;
                    Ok(())
                })
                .await;
        }
        Err((err_code, err_msg)) => {
            let status = if err_code.as_deref() == Some("CANCELLED") {
                "cancelled"
            } else {
                "failed"
            };
            let tid_c = task_id.clone();
            let _ = state
                .db
                .with_conn(move |c| {
                    c.execute(
                        "UPDATE ai_generation_tasks
                         SET status = ?2, error_code = ?3, error_message = ?4, completed_at = ?5
                         WHERE id = ?1",
                        params![tid_c, status, err_code, err_msg, completed_at],
                    )?;
                    Ok(())
                })
                .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_provider_image_call(
    state: &AppState,
    owner: &str,
    provider: &AiProviderRecord,
    model_id: &str,
    task_kind: &str,
    prompt: &str,
    params: &Value,
    source_asset_ids: &[String],
    session_id: Option<&str>,
) -> AppResult<(Option<String>, Vec<String>)> {
    let api_key = crate::api::ai::provider_key(state, provider).await?;
    let http = build_http_client(
        provider.proxy_mode,
        provider.encrypted_custom_proxy_url.as_deref(),
        Some(format!("ai_provider:{}:proxy_url", provider.id).as_bytes()),
        &state.db,
        &state.vault,
        &state.ss_tunnels,
        Duration::from_secs(12),
        Duration::from_secs(provider.timeout_secs.clamp(30, 240)),
        true,
    )
    .await?;

    let mut source_images: Vec<(String, Vec<u8>)> = Vec::new();
    for aid in source_asset_ids.iter().take(4) {
        let (dto, bytes) = load_asset_bytes(state, owner, aid).await?;
        source_images.push((dto.mime_type, bytes));
    }

    let (revised_prompt, raw_images): (Option<String>, Vec<(String, Vec<u8>)>) =
        match provider.provider_type {
            ProviderType::Gemini => {
                generate_gemini_images(
                    &http.client,
                    &provider.base_url,
                    &api_key,
                    model_id,
                    prompt,
                    params,
                    &source_images,
                )
                .await?
            }
            _ => {
                generate_openai_compat_images(
                    state,
                    &http.client,
                    provider,
                    &api_key,
                    model_id,
                    task_kind,
                    prompt,
                    params,
                    &source_images,
                )
                .await?
            }
        };

    if raw_images.is_empty() {
        return Err(AppError::Upstream(
            "Provider returned no image data".into(),
        ));
    }

    let mut stored_ids = Vec::with_capacity(raw_images.len());
    for (idx, (mime, bytes)) in raw_images.into_iter().enumerate() {
        let ext = match mime.as_str() {
            "image/jpeg" => "jpg",
            "image/webp" => "webp",
            "image/gif" => "gif",
            _ => "png",
        };
        let dto = store_asset(
            state,
            owner,
            session_id,
            None,
            "generated_image",
            &format!("generated-{}-{}.{ext}", Utc::now().format("%H%M%S"), idx + 1),
            &mime,
            &bytes,
            json!({
                "provider_id": provider.id,
                "model_id": model_id,
                "prompt": prompt,
                "revised_prompt": revised_prompt,
            }),
        )
        .await?;
        stored_ids.push(dto.id);
    }

    Ok((revised_prompt, stored_ids))
}

async fn generate_gemini_images(
    client: &reqwest::Client,
    base_url: &str,
    api_key: &str,
    model_id: &str,
    prompt: &str,
    params: &Value,
    source_images: &[(String, Vec<u8>)],
) -> AppResult<(Option<String>, Vec<(String, Vec<u8>)>)> {
    let root = gemini_root(base_url);
    let clean_model = model_id.trim().strip_prefix("models/").unwrap_or(model_id.trim());

    if clean_model.to_ascii_lowercase().starts_with("imagen-") {
        let url = format!("{root}/v1beta/models/{clean_model}:predict");
        let count = params.get("count").and_then(Value::as_u64).unwrap_or(1).clamp(1, 4);
        let mut p = json!({ "sampleCount": count });
        if let Some(ar) = params.get("aspect_ratio").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            p["aspectRatio"] = json!(ar);
        }
        let body = json!({
            "instances": [{ "prompt": prompt }],
            "parameters": p,
        });
        let resp = client
            .post(&url)
            .header("x-goog-api-key", api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| AppError::Upstream(format!("Imagen request failed: {e}")))?;
        if !resp.status().is_success() {
            let st = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            return Err(AppError::Upstream(format!("Imagen API error ({st}): {}", &txt[..txt.len().min(300)])));
        }
        let val: Value = resp.json().await.map_err(|e| AppError::Upstream(e.to_string()))?;
        let mut imgs = Vec::new();
        if let Some(preds) = val.get("predictions").and_then(Value::as_array) {
            for pred in preds {
                if let Some(b64) = pred.get("bytesBase64Encoded").and_then(Value::as_str) {
                    let mime = pred
                        .get("mimeType")
                        .and_then(Value::as_str)
                        .unwrap_or("image/png")
                        .to_string();
                    if let Ok(raw) = B64.decode(b64) {
                        imgs.push((mime, raw));
                    }
                }
            }
        }
        return Ok((None, imgs));
    }

    // Native Gemini multimodal image generation/editing (`generateContent` with `responseModalities`)
    let mut candidates_to_try = vec![clean_model.to_string()];
    if clean_model == "gemini-2.5-flash-image-preview" {
        candidates_to_try.push("gemini-2.5-flash-image".to_string());
        candidates_to_try.push("gemini-2.0-flash-preview-image-generation".to_string());
    }
    let mut parts = vec![json!({ "text": prompt })];
    for (mime, bytes) in source_images {
        parts.push(json!({
            "inlineData": {
                "mimeType": mime,
                "data": B64.encode(bytes),
            }
        }));
    }
    let mut body = json!({
        "contents": [{ "role": "user", "parts": parts }],
        "generationConfig": {
            "responseModalities": ["TEXT", "IMAGE"]
        }
    });
    if let Some(ratio) = params["aspect_ratio"].as_str().filter(|v| !v.is_empty()) {
        body["generationConfig"]["imageConfig"] = json!({"aspectRatio": ratio});
    }
    let mut last_err = None;
    let mut ok_val = None;
    for candidate_model in candidates_to_try {
        let url = format!("{root}/v1beta/models/{candidate_model}:generateContent");
        let resp = client
            .post(&url)
            .header("x-goog-api-key", api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| AppError::Upstream(format!("Gemini image request failed: {e}")))?;
        if resp.status().is_success() {
            ok_val = Some(resp.json::<Value>().await.map_err(|e| AppError::Upstream(e.to_string()))?);
            break;
        }
        let st = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        last_err = Some((st, txt));
        if st != reqwest::StatusCode::NOT_FOUND {
            break;
        }
    }
    let val = match ok_val {
        Some(v) => v,
        None => {
            let (st, txt) = last_err.unwrap_or((reqwest::StatusCode::BAD_GATEWAY, String::new()));
            return Err(AppError::Upstream(format!(
                "Gemini image API error ({st}): {}",
                &txt[..txt.len().min(300)]
            )));
        }
    };
    let mut revised: Option<String> = None;
    let mut imgs = Vec::new();
    if let Some(cands) = val.get("candidates").and_then(Value::as_array) {
        for cand in cands {
            if let Some(parts) = cand.pointer("/content/parts").and_then(Value::as_array) {
                for p in parts {
                    if let Some(t) = p.get("text").and_then(Value::as_str)
                        && !t.trim().is_empty()
                    {
                        revised = Some(t.trim().to_string());
                    }
                    if let Some(inline) = p.get("inlineData").or_else(|| p.get("inline_data"))
                        && let Some(data) = inline.get("data").and_then(Value::as_str)
                    {
                        let mime = inline
                            .get("mimeType")
                            .or_else(|| inline.get("mime_type"))
                            .and_then(Value::as_str)
                            .unwrap_or("image/png")
                            .to_string();
                        if let Ok(raw) = B64.decode(data) {
                            imgs.push((mime, raw));
                        }
                    }
                }
            }
        }
    }
    Ok((revised, imgs))
}

#[allow(clippy::too_many_arguments)]
async fn generate_openai_compat_images(
    state: &AppState,
    client: &reqwest::Client,
    provider: &AiProviderRecord,
    api_key: &str,
    model_id: &str,
    _task_kind: &str,
    prompt: &str,
    params: &Value,
    source_images: &[(String, Vec<u8>)],
) -> AppResult<(Option<String>, Vec<(String, Vec<u8>)>)> {
    let base = openai_root(&provider.base_url);
    let url = format!("{base}/images/generations");
    let count = params.get("count").and_then(Value::as_u64).unwrap_or(1).clamp(1, 4);
    let mut body = json!({
        "model": model_id,
        "prompt": prompt,
        "n": count,
    });
    if let Some(sz) = params.get("size").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        body["size"] = json!(sz);
    }
    // Only send OpenAI-specific quality/background/output_format parameters to OpenAI / GPT-Image models
    let is_openai_img = provider.provider_type == ProviderType::Openai
        || model_id.to_ascii_lowercase().contains("gpt-image")
        || model_id.to_ascii_lowercase().contains("dall-e");
    if is_openai_img {
        if let Some(q) = params.get("quality").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            body["quality"] = json!(q);
        }
        if model_id.to_ascii_lowercase().contains("gpt-image") {
            if let Some(bg) = params.get("background").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                body["background"] = json!(bg);
            }
            if let Some(fmt) = params.get("output_format").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                body["output_format"] = json!(fmt);
            }
        } else {
            body["response_format"] = json!("b64_json");
        }
    } else {
        body["response_format"] = json!("b64_json");
        if let Some(seed) = params.get("seed").and_then(Value::as_i64) {
            body["seed"] = json!(seed);
        }
    }
    if !source_images.is_empty() && provider.provider_type != ProviderType::Openai {
        // For compatible image-to-image gateways that accept `image` data URI
        let (mime, bytes) = &source_images[0];
        body["image"] = json!(format!("data:{mime};base64,{}", B64.encode(bytes)));
    }

    let mut req = client.post(&url).bearer_auth(api_key).json(&body);
    if provider.provider_type == ProviderType::AzureOpenai {
        req = client
            .post(&url)
            .header("api-key", api_key)
            .json(&body);
    }
    let mut custom_hdrs: Vec<(String, String)> = Vec::new();
    if let Some(enc_hdrs) = provider.encrypted_headers.as_deref()
        && let Ok(raw) = state
            .vault
            .decrypt(
                format!("ai_provider:{}:headers", provider.id).as_bytes(),
                enc_hdrs,
            )
            .await
        && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw)
    {
        for (k, v) in map {
            if let Some(sv) = v.as_str() {
                custom_hdrs.push((k, sv.to_string()));
            }
        }
    }
    for (k, v) in &custom_hdrs {
        req = req.header(k.as_str(), v.as_str());
    }
    let resp = req
        .send()
        .await
        .map_err(|e| AppError::Upstream(format!("Image API request failed: {e}")))?;
    if !resp.status().is_success() {
        let st = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        let ml = model_id.to_ascii_lowercase();
        let is_multimodal_chat_img =
            ml.contains("nano-banana") || (ml.contains("gemini") && ml.contains("image"));
        if is_multimodal_chat_img
            && matches!(st.as_u16(), 400 | 404 | 405 | 501)
            && let Ok(Some(res)) = try_openai_chat_multimodal_image(
                state,
                client,
                base,
                provider.provider_type,
                api_key,
                model_id,
                prompt,
                source_images,
                &custom_hdrs,
            )
            .await
        {
            return Ok(res);
        }
        return Err(AppError::Upstream(format!(
            "Image API error ({st}): {}",
            &txt[..txt.len().min(300)]
        )));
    }
    let val: Value = resp.json().await.map_err(|e| AppError::Upstream(e.to_string()))?;
    let mut revised = None;
    let mut imgs = Vec::new();
    let default_mime = match params.get("output_format").and_then(Value::as_str) {
        Some("jpeg" | "jpg") => "image/jpeg",
        Some("webp") => "image/webp",
        _ => "image/png",
    };

    if let Some(arr) = val.get("data").and_then(Value::as_array) {
        for item in arr {
            if revised.is_none()
                && let Some(rp) = item.get("revised_prompt").and_then(Value::as_str)
            {
                revised = Some(rp.to_string());
            }
            if let Some(b64) = item.get("b64_json").and_then(Value::as_str) {
                if let Ok(raw) = B64.decode(b64) {
                    imgs.push((default_mime.to_string(), raw));
                }
            } else if let Some(img_url) = item.get("url").and_then(Value::as_str) {
                let (mime, raw) = fetch_remote_image_safe(state, client, img_url).await?;
                imgs.push((mime, raw));
            }
        }
    }
    Ok((revised, imgs))
}

#[allow(clippy::too_many_arguments)]
async fn try_openai_chat_multimodal_image(
    state: &AppState,
    client: &reqwest::Client,
    base: &str,
    provider_type: ProviderType,
    api_key: &str,
    model_id: &str,
    prompt: &str,
    source_images: &[(String, Vec<u8>)],
    custom_hdrs: &[(String, String)],
) -> AppResult<Option<(Option<String>, Vec<(String, Vec<u8>)>)>> {
    let url = format!("{base}/chat/completions");
    let content = if source_images.is_empty() {
        json!(prompt)
    } else {
        let mut parts = vec![json!({ "type": "text", "text": prompt })];
        for (mime, bytes) in source_images {
            parts.push(json!({
                "type": "image_url",
                "image_url": { "url": format!("data:{mime};base64,{}", B64.encode(bytes)) }
            }));
        }
        Value::Array(parts)
    };
    let body = json!({
        "model": model_id,
        "messages": [{ "role": "user", "content": content }],
        "modalities": ["image", "text"],
        "stream": false,
    });
    let mut req = client.post(&url).bearer_auth(api_key).json(&body);
    if provider_type == ProviderType::AzureOpenai {
        req = client.post(&url).header("api-key", api_key).json(&body);
    }
    for (k, v) in custom_hdrs {
        req = req.header(k.as_str(), v.as_str());
    }
    let resp = req
        .send()
        .await
        .map_err(|e| AppError::Upstream(format!("Chat image request failed: {e}")))?;
    if !resp.status().is_success() {
        return Ok(None);
    }
    let val: Value = resp.json().await.map_err(|e| AppError::Upstream(e.to_string()))?;
    let mut imgs: Vec<(String, Vec<u8>)> = Vec::new();
    let mut revised: Option<String> = None;

    let decode_data_uri = |uri: &str| -> Option<(String, Vec<u8>)> {
        let rest = uri.strip_prefix("data:")?;
        let (meta, data) = rest.split_once(',')?;
        let mime = meta.split(';').next().unwrap_or("image/png").to_string();
        if !meta.contains("base64") {
            return None;
        }
        let cleaned: String = data.chars().filter(|c| !c.is_whitespace()).collect();
        B64.decode(cleaned).ok().map(|raw| (mime, raw))
    };

    if let Some(msg) = val.pointer("/choices/0/message") {
        // 1. OpenRouter / compatible `message.images` array
        if let Some(arr) = msg.get("images").and_then(Value::as_array) {
            for item in arr {
                let u = item
                    .pointer("/image_url/url")
                    .or_else(|| item.get("url"))
                    .and_then(Value::as_str);
                if let Some(uri) = u {
                    if let Some(pair) = decode_data_uri(uri) {
                        imgs.push(pair);
                    } else if (uri.starts_with("http://") || uri.starts_with("https://"))
                        && let Ok(pair) = fetch_remote_image_safe(state, client, uri).await
                    {
                        imgs.push(pair);
                    }
                }
            }
        }
        // 2. Multimodal `message.content` array or markdown `data:image/...;base64,...`
        if let Some(text) = msg.get("content").and_then(Value::as_str) {
            let mut cursor = text;
            while let Some(idx) = cursor.find("data:image/") {
                let slice = &cursor[idx..];
                let end = slice
                    .find([')', '"', '\'', ' ', '\n', '\r'])
                    .unwrap_or(slice.len());
                if let Some(pair) = decode_data_uri(&slice[..end]) {
                    imgs.push(pair);
                }
                cursor = &slice[end..];
            }
            if !text.contains("data:image/") && !text.trim().is_empty() {
                revised = Some(text.trim().chars().take(400).collect());
            }
        } else if let Some(parts) = msg.get("content").and_then(Value::as_array) {
            for p in parts {
                if let Some(uri) = p.pointer("/image_url/url").and_then(Value::as_str) {
                    if let Some(pair) = decode_data_uri(uri) {
                        imgs.push(pair);
                    } else if (uri.starts_with("http://") || uri.starts_with("https://"))
                        && let Ok(pair) = fetch_remote_image_safe(state, client, uri).await
                    {
                        imgs.push(pair);
                    }
                }
            }
        }
    }
    if imgs.is_empty() {
        Ok(None)
    } else {
        Ok(Some((revised, imgs)))
    }
}

pub async fn cancel_image_task(state: &AppState, owner: &str, task_id: &str) -> AppResult<ImageTaskDto> {
    let dto = get_image_task(state, owner, task_id).await?;
    if let Some(tok) = ACTIVE_IMAGE_TASKS.read().await.get(task_id) {
        tok.cancel();
    }
    let tid = task_id.to_string();
    let now = Utc::now().to_rfc3339();
    state
        .db
        .with_conn(move |c| {
            c.execute(
                "UPDATE ai_generation_tasks SET status = 'cancelled', completed_at = ?2 WHERE id = ?1 AND status IN ('pending', 'running')",
                params![tid, now],
            )?;
            Ok(())
        })
        .await?;
    get_image_task(state, owner, &dto.id).await
}

pub async fn get_image_task(state: &AppState, owner: &str, task_id: &str) -> AppResult<ImageTaskDto> {
    let tid = task_id.to_string();
    let owner_s = owner.to_string();
    let mut dto = state
        .db
        .with_conn(move |c| {
            c.query_row(
                "SELECT id, owner, session_id, provider_id, model_id, task_kind, prompt, revised_prompt,
                        params_json, source_asset_ids_json, result_asset_ids_json, status,
                        error_code, error_message, cost, currency, started_at, completed_at, created_at
                 FROM ai_generation_tasks WHERE id = ?1",
                [&tid],
                |r| {
                    let params_s: String = r.get(8)?;
                    let src_s: String = r.get(9)?;
                    let res_s: String = r.get(10)?;
                    Ok(ImageTaskDto {
                        id: r.get(0)?,
                        owner: r.get(1)?,
                        session_id: r.get(2)?,
                        provider_id: r.get(3)?,
                        model_id: r.get(4)?,
                        task_kind: r.get(5)?,
                        prompt: r.get(6)?,
                        revised_prompt: r.get(7)?,
                        params: serde_json::from_str(&params_s).unwrap_or_else(|_| json!({})),
                        source_asset_ids: serde_json::from_str(&src_s).unwrap_or_default(),
                        result_asset_ids: serde_json::from_str(&res_s).unwrap_or_default(),
                        assets: Vec::new(),
                        status: r.get(11)?,
                        error_code: r.get(12)?,
                        error_message: r.get(13)?,
                        cost: r.get(14)?,
                        currency: r.get(15)?,
                        started_at: r.get(16)?,
                        completed_at: r.get(17)?,
                        created_at: r.get(18)?,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| AppError::NotFound(format!("Image task '{tid}' not found")))
        })
        .await?;

    if dto.owner != owner_s {
        return Err(AppError::Unauthorized("Cross-user image task access denied".into()));
    }
    dto.assets = load_task_assets(state, &owner_s, &dto.result_asset_ids).await?;
    Ok(dto)
}

pub async fn list_image_tasks(state: &AppState, owner: &str, limit: i64) -> AppResult<Vec<ImageTaskDto>> {
    let owner_s = owner.to_string();
    let lim = limit.clamp(1, 100);
    let mut rows = state
        .db
        .with_conn(move |c| {
            let mut stmt = c.prepare(
                "SELECT id, owner, session_id, provider_id, model_id, task_kind, prompt, revised_prompt,
                        params_json, source_asset_ids_json, result_asset_ids_json, status,
                        error_code, error_message, cost, currency, started_at, completed_at, created_at
                 FROM ai_generation_tasks WHERE owner = ?1 ORDER BY created_at DESC LIMIT ?2",
            )?;
            let out = stmt
                .query_map(params![owner_s, lim], |r| {
                    let params_s: String = r.get(8)?;
                    let src_s: String = r.get(9)?;
                    let res_s: String = r.get(10)?;
                    Ok(ImageTaskDto {
                        id: r.get(0)?,
                        owner: r.get(1)?,
                        session_id: r.get(2)?,
                        provider_id: r.get(3)?,
                        model_id: r.get(4)?,
                        task_kind: r.get(5)?,
                        prompt: r.get(6)?,
                        revised_prompt: r.get(7)?,
                        params: serde_json::from_str(&params_s).unwrap_or_else(|_| json!({})),
                        source_asset_ids: serde_json::from_str(&src_s).unwrap_or_default(),
                        result_asset_ids: serde_json::from_str(&res_s).unwrap_or_default(),
                        assets: Vec::new(),
                        status: r.get(11)?,
                        error_code: r.get(12)?,
                        error_message: r.get(13)?,
                        cost: r.get(14)?,
                        currency: r.get(15)?,
                        started_at: r.get(16)?,
                        completed_at: r.get(17)?,
                        created_at: r.get(18)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(out)
        })
        .await?;

    for t in &mut rows {
        if !t.result_asset_ids.is_empty() {
            t.assets = load_task_assets(state, owner, &t.result_asset_ids).await?;
        }
    }
    Ok(rows)
}

async fn load_task_assets(
    state: &AppState,
    owner: &str,
    ids: &[String],
) -> AppResult<Vec<AssetDto>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let all = super::assets::list_assets(state, owner, Some("generated_image".into()), 200).await?;
    Ok(ids
        .iter()
        .filter_map(|id| all.iter().find(|a| &a.id == id).cloned())
        .collect())
}
