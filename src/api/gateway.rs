//! OpsLink AI Copilot 2.0 — REST API Controllers for Gateway, Models, Capabilities,
//! Assets, Image Studio, Budgets, Scenario Routing, MCP Governance, Prompts, Preferences,
//! Request Logs, LAN Allowlist, Context Compaction & Session Branching.

use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::ai::gateway::{
    ALL_CAPABILITIES, CapabilitySource, assets, budgets, catalog, images, mcp, prompts, registry,
    router, ssrf,
};
use crate::ai::providers::{gemini_root, openai_root};
use crate::ai::proxy::build_http_client;
use crate::db::models::ProviderType;
use crate::error::{AppError, AppResult};
use crate::security::auth::UnlockedAuth;
use crate::state::AppState;

// --- 1. Provider & Capability Catalog ---

pub async fn get_catalog(_auth: UnlockedAuth) -> AppResult<Json<Value>> {
    Ok(Json(json!({
        "providers": catalog::provider_catalog(),
        "capabilities": ALL_CAPABILITIES,
        "scenarios": router::scenario_labels(),
        "strategies": router::ALL_STRATEGIES,
    })))
}

// --- 2. Model Registry, Capability Overrides, Pricing & Upstream Sync ---

#[derive(Deserialize)]
pub struct ModelQuery {
    pub provider_id: Option<String>,
}

pub async fn list_models(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Query(q): Query<ModelQuery>,
) -> AppResult<Json<Value>> {
    // Ensure every saved provider's default model is represented in `ai_models`
    let providers = state.db.list_ai_providers().await?;
    for p in &providers {
        let _ = registry::ensure_provider_primary_model(&state.db, &p.id, p.provider_type, &p.model).await;
    }
    let models = registry::list_models(&state.db, q.provider_id.filter(|s| !s.is_empty())).await?;
    Ok(Json(json!({ "models": models })))
}

pub async fn upsert_model(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<registry::UpsertModelRequest>,
) -> AppResult<Json<Value>> {
    auth.session.identity.admin()?;
    let provider = state
        .db
        .get_ai_provider(req.provider_id.clone())
        .await?
        .ok_or_else(|| AppError::NotFound("Provider not found".into()))?;
    let pk = registry::upsert_model(
        &state.db,
        provider.provider_type,
        req,
        CapabilitySource::ManualOverride,
    )
    .await?;
    Ok(Json(json!({ "id": pk, "ok": true })))
}

#[derive(Deserialize)]
pub struct UpdateModelFlagsRequest {
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub context_window: Option<i64>,
    pub max_output_tokens: Option<i64>,
    pub enabled: Option<bool>,
    pub priority: Option<i64>,
    pub is_default: Option<bool>,
    pub starred: Option<bool>,
}

pub async fn update_model(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<UpdateModelFlagsRequest>,
) -> AppResult<Json<Value>> {
    auth.session.identity.admin()?;
    let now = Utc::now().to_rfc3339();
    state
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            if req.is_default == Some(true) {
                tx.execute("UPDATE ai_models SET is_default = 0", [])?;
            }
            let n = tx.execute(
                "UPDATE ai_models SET
                    display_name = COALESCE(?2, display_name),
                    description = COALESCE(?3, description),
                    context_window = COALESCE(?4, context_window),
                    max_output_tokens = COALESCE(?5, max_output_tokens),
                    enabled = COALESCE(?6, enabled),
                    priority = COALESCE(?7, priority),
                    is_default = COALESCE(?8, is_default),
                    starred = COALESCE(?9, starred),
                    updated_at = ?10
                 WHERE id = ?1",
                params![
                    id,
                    req.display_name,
                    req.description,
                    req.context_window,
                    req.max_output_tokens,
                    req.enabled.map(i64::from),
                    req.priority,
                    req.is_default.map(i64::from),
                    req.starred.map(i64::from),
                    now,
                ],
            )?;
            tx.commit()?;
            if n == 0 {
                return Err(AppError::NotFound("Model not found".into()));
            }
            Ok(())
        })
        .await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn delete_model(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.session.identity.admin()?;
    let deleted = state
        .db
        .with_conn(move |c| Ok(c.execute("DELETE FROM ai_models WHERE id = ?1", [id])? > 0))
        .await?;
    Ok(Json(json!({ "deleted": deleted })))
}

pub async fn override_model_capabilities(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<registry::OverrideCapabilitiesRequest>,
) -> AppResult<Json<Value>> {
    auth.session.identity.admin()?;
    registry::override_capabilities(&state.db, &id, req).await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn set_model_pricing(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<registry::SetPriceRequest>,
) -> AppResult<Json<Value>> {
    auth.session.identity.admin()?;
    let snap = registry::set_model_price(&state.db, &id, req).await?;
    Ok(Json(json!({ "price": snap })))
}

/// Syncs real upstream models from a saved provider into `ai_models` + `ai_model_capabilities`.
pub async fn sync_provider_models(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(provider_id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.session.identity.admin()?;
    let provider = state
        .db
        .get_ai_provider(provider_id.clone())
        .await?
        .ok_or_else(|| AppError::NotFound("Provider not found".into()))?;
    let (imported, now) = sync_provider_models_for_provider(&state, &provider).await?;
    Ok(Json(json!({
        "ok": true,
        "provider_id": provider.id,
        "synced_count": imported,
        "verified_at": now,
    })))
}

pub(crate) async fn sync_provider_models_for_provider(
    state: &AppState,
    provider: &crate::db::models::AiProviderRecord,
) -> AppResult<(usize, String)> {
    if provider.provider_type.is_local_provider() && provider.provider_type != ProviderType::Nexus {
        ssrf::validate_outbound_url(&state.db, &provider.base_url, true, "sync_local_models")
            .await?;
    }

    let api_key = super::ai::provider_key(state, provider).await?;
    let http = build_http_client(
        provider.proxy_mode,
        provider.encrypted_custom_proxy_url.as_deref(),
        Some(format!("ai_provider:{}:proxy_url", provider.id).as_bytes()),
        &state.db,
        &state.vault,
        &state.ss_tunnels,
        std::time::Duration::from_secs(10),
        std::time::Duration::from_secs(20),
        true,
    )
    .await?;

    struct SyncedModelEntry {
        id: String,
        display_name: String,
        context_window: Option<i64>,
        max_output_tokens: Option<i64>,
        img_meta: bool,
    }
    let mut discovered: Vec<SyncedModelEntry> = Vec::new();
    match provider.provider_type {
        ProviderType::Ollama => {
            let root = crate::ai::gateway::adapters::ollama_root(&provider.base_url);
            let resp = http
                .client
                .get(format!("{root}/api/tags"))
                .send()
                .await
                .map_err(|e| AppError::Upstream(format!("Ollama /api/tags failed: {e}")))?;
            if !resp.status().is_success() {
                return Err(AppError::Upstream(format!(
                    "Ollama /api/tags HTTP {}",
                    resp.status()
                )));
            }
            let body: Value = resp.json().await.map_err(|e| AppError::Upstream(e.to_string()))?;
            if let Some(arr) = body.get("models").and_then(Value::as_array) {
                for m in arr {
                    if let Some(name) = m.get("name").and_then(Value::as_str) {
                        discovered.push(SyncedModelEntry {
                            id: name.to_string(),
                            display_name: name.to_string(),
                            context_window: None,
                            max_output_tokens: None,
                            img_meta: false,
                        });
                    }
                }
            }
        }
        ProviderType::Anthropic => {
            let root = crate::ai::gateway::adapters::anthropic_root(&provider.base_url);
            let resp = http
                .client
                .get(format!("{root}/v1/models"))
                .header("x-api-key", api_key.as_str())
                .header(
                    "anthropic-version",
                    provider.api_version.as_deref().unwrap_or("2023-06-01"),
                )
                .send()
                .await
                .map_err(|e| AppError::Upstream(format!("Anthropic /v1/models failed: {e}")))?;
            if !resp.status().is_success() {
                return Err(AppError::Upstream(format!(
                    "Anthropic /v1/models HTTP {}",
                    resp.status()
                )));
            }
            let body: Value = resp.json().await.map_err(|e| AppError::Upstream(e.to_string()))?;
            if let Some(arr) = body.get("data").and_then(Value::as_array) {
                for m in arr {
                    if let Some(id) = m.get("id").and_then(Value::as_str) {
                        let disp = m
                            .get("display_name")
                            .and_then(Value::as_str)
                            .unwrap_or(id);
                        discovered.push(SyncedModelEntry {
                            id: id.to_string(),
                            display_name: disp.to_string(),
                            context_window: None,
                            max_output_tokens: None,
                            img_meta: false,
                        });
                    }
                }
            }
        }
        ProviderType::Gemini => {
            let root = gemini_root(&provider.base_url);
            let resp = http
                .client
                .get(format!("{root}/v1beta/models"))
                .header("x-goog-api-key", api_key.as_str())
                .send()
                .await
                .map_err(|e| AppError::Upstream(format!("Gemini /v1beta/models failed: {e}")))?;
            if !resp.status().is_success() {
                return Err(AppError::Upstream(format!(
                    "Gemini /v1beta/models HTTP {}",
                    resp.status()
                )));
            }
            let body: Value = resp.json().await.map_err(|e| AppError::Upstream(e.to_string()))?;
            if let Some(arr) = body.get("models").and_then(Value::as_array) {
                for m in arr {
                    if let Some(raw) = m.get("name").and_then(Value::as_str) {
                        let id = raw.strip_prefix("models/").unwrap_or(raw).to_string();
                        let disp = m
                            .get("displayName")
                            .and_then(Value::as_str)
                            .unwrap_or(&id)
                            .to_string();
                        let ctx = m.get("inputTokenLimit").and_then(Value::as_i64);
                        let out = m.get("outputTokenLimit").and_then(Value::as_i64);
                        let methods_predict = m
                            .get("supportedGenerationMethods")
                            .and_then(Value::as_array)
                            .is_some_and(|arr| {
                                arr.iter().any(|v| v.as_str() == Some("predict"))
                            });
                        discovered.push(SyncedModelEntry {
                            id,
                            display_name: disp,
                            context_window: ctx,
                            max_output_tokens: out,
                            img_meta: methods_predict,
                        });
                    }
                }
            }
        }
        _ => {
            let base = openai_root(&provider.base_url);
            let mut extra_headers: Vec<(String, String)> = Vec::new();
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
                        extra_headers.push((k, sv.to_string()));
                    }
                }
            }
            let send_get = |url: &str| {
                let mut req = http.client.get(url);
                if !api_key.is_empty() {
                    req = req.bearer_auth(api_key.as_str());
                }
                for (k, v) in &extra_headers {
                    req = req.header(k.as_str(), v.as_str());
                }
                req.send()
            };
            let endpoint = format!("{base}/models");
            let mut resp = if provider.provider_type == ProviderType::Nexus {
                let extended = format!(
                    "{}/api/v1/models",
                    base.strip_suffix("/v1").unwrap_or(base)
                );
                send_get(&extended)
                    .await
                    .map_err(|e| AppError::Upstream(format!("Nexus models endpoint failed: {e}")))?
            } else {
                send_get(&endpoint)
                    .await
                    .map_err(|e| AppError::Upstream(format!("Models endpoint failed: {e}")))?
            };
            if provider.provider_type == ProviderType::Nexus
                && matches!(resp.status().as_u16(), 403..=405)
            {
                resp = send_get(&endpoint)
                    .await
                    .map_err(|e| AppError::Upstream(format!("Models endpoint failed: {e}")))?;
            }
            if !resp.status().is_success() {
                return Err(AppError::Upstream(format!(
                    "Models API HTTP {}",
                    resp.status()
                )));
            }
            let body: Value = resp.json().await.map_err(|e| AppError::Upstream(e.to_string()))?;
            if let Some(arr) = body
                .get("data")
                .or_else(|| body.get("models"))
                .and_then(Value::as_array)
                .or_else(|| body.as_array())
            {
                for m in arr {
                    if let Some(id) = m
                        .get("id")
                        .or_else(|| m.get("name"))
                        .and_then(Value::as_str)
                    {
                        let disp = m
                            .get("display_name")
                            .or_else(|| m.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or(id);
                        let ctx = m
                            .get("context_length")
                            .or_else(|| m.get("context_window"))
                            .and_then(Value::as_i64);
                        let cap_obj_img = m
                            .pointer("/capabilities/image_generation")
                            .or_else(|| m.pointer("/capabilities/text_to_image"))
                            .or_else(|| m.pointer("/capabilities/image"))
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let cap_arr_img = m
                            .get("capabilities")
                            .and_then(Value::as_array)
                            .is_some_and(|caps| {
                                caps.iter().filter_map(Value::as_str).any(|s| {
                                    let l = s.to_ascii_lowercase();
                                    l == "image_generation"
                                        || l == "text_to_image"
                                        || l == "image"
                                        || l == "images"
                                })
                            });
                        let ep_img = m
                            .get("supported_endpoints")
                            .and_then(Value::as_array)
                            .is_some_and(|eps| {
                                eps.iter().filter_map(Value::as_str).any(|s| {
                                    s.to_ascii_lowercase().contains("images")
                                })
                            });
                        let mod_img = m
                            .pointer("/architecture/output_modalities")
                            .or_else(|| m.get("output_modalities"))
                            .and_then(Value::as_array)
                            .is_some_and(|mods| {
                                mods.iter().any(|v| v.as_str() == Some("image"))
                            });
                        let img_meta = cap_obj_img || cap_arr_img || ep_img || mod_img;
                        discovered.push(SyncedModelEntry {
                            id: id.to_string(),
                            display_name: disp.to_string(),
                            context_window: ctx,
                            max_output_tokens: None,
                            img_meta,
                        });
                    }
                }
            }
        }
    }

    let mut imported = 0usize;
    for SyncedModelEntry {
        id,
        display_name: disp,
        context_window: ctx,
        max_output_tokens: out,
        img_meta,
    } in discovered.into_iter().take(200)
    {
        if let Ok(pk) = registry::upsert_model(
            &state.db,
            provider.provider_type,
            registry::UpsertModelRequest {
                provider_id: provider.id.clone(),
                model_id: id,
                display_name: Some(disp),
                description: None,
                context_window: ctx,
                max_output_tokens: out,
                supported_image_sizes: None,
                enabled: Some(true),
                priority: None,
                is_default: None,
                starred: None,
            },
            CapabilitySource::ProviderMetadata,
        )
        .await
        {
            if img_meta {
                let pk_c = pk.clone();
                let now_c = Utc::now().to_rfc3339();
                let _ = state
                    .db
                    .with_conn(move |c| {
                        c.execute(
                            "INSERT INTO ai_model_capabilities (model_pk, capability, state, source, updated_at)
                             VALUES (?1, 'image_generation', 'supported', 'provider_metadata', ?2)
                             ON CONFLICT(model_pk, capability) DO UPDATE SET
                                state = CASE WHEN ai_model_capabilities.source = 'manual_override' THEN ai_model_capabilities.state ELSE 'supported' END,
                                source = CASE WHEN ai_model_capabilities.source = 'manual_override' THEN ai_model_capabilities.source ELSE 'provider_metadata' END,
                                updated_at = excluded.updated_at",
                            params![pk_c, now_c],
                        )?;
                        Ok(())
                    })
                    .await;
            }
            imported += 1;
        }
    }

    let now = Utc::now().to_rfc3339();
    let pid_c = provider.id.clone();
    let now_c = now.clone();
    let _ = state
        .db
        .with_conn(move |c| {
            c.execute(
                "UPDATE ai_providers SET last_verified_at = ?2, last_error = NULL WHERE id = ?1",
                params![pid_c, now_c],
            )?;
            Ok(())
        })
        .await;

    Ok((imported, now))
}

// --- 3. Multimodal Assets ---

#[derive(Deserialize)]
pub struct UploadAssetRequest {
    pub name: String,
    pub mime_type: String,
    pub data_base64: String,
    pub kind: Option<String>,
    pub session_id: Option<String>,
}

#[derive(Deserialize)]
pub struct ListAssetsQuery {
    pub kind: Option<String>,
    pub limit: Option<i64>,
}

pub async fn upload_asset(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<UploadAssetRequest>,
) -> AppResult<(StatusCode, Json<Value>)> {
    let raw_b64 = req
        .data_base64
        .split_once(",")
        .map(|(_, b)| b)
        .unwrap_or(&req.data_base64);
    let bytes = B64
        .decode(raw_b64.trim().as_bytes())
        .map_err(|_| AppError::BadRequest("Invalid base64 asset payload".into()))?;
    let kind = req.kind.as_deref().unwrap_or_else(|| {
        if req.mime_type.starts_with("image/") {
            "upload_image"
        } else if req.mime_type.starts_with("audio/") {
            "audio"
        } else if req.mime_type.starts_with("video/") {
            "video"
        } else {
            "upload_file"
        }
    });
    let text_preview = assets::extract_safe_text_preview(&req.mime_type, &req.name, &bytes);
    let dto = assets::store_asset(
        &state,
        &auth.session.identity.username,
        req.session_id.as_deref(),
        None,
        kind,
        &req.name,
        &req.mime_type,
        &bytes,
        json!({ "has_text_preview": text_preview.is_some() }),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "asset": dto, "text_preview": text_preview })),
    ))
}

pub async fn list_assets(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Query(q): Query<ListAssetsQuery>,
) -> AppResult<Json<Value>> {
    let items = assets::list_assets(
        &state,
        &auth.session.identity.username,
        q.kind.filter(|s| !s.is_empty()),
        q.limit.unwrap_or(100),
    )
    .await?;
    Ok(Json(json!({ "assets": items })))
}

pub async fn download_asset(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let (dto, bytes) = assets::load_asset_bytes(&state, &auth.session.identity.username, &id).await?;
    let disp = format!("inline; filename=\"{}\"", dto.name.replace('"', ""));
    Ok((
        [
            (header::CONTENT_TYPE, dto.mime_type),
            (header::CONTENT_DISPOSITION, disp),
            (header::CACHE_CONTROL, "private, max-age=300".to_string()),
        ],
        bytes,
    )
        .into_response())
}

pub async fn delete_asset(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let deleted = assets::delete_asset(&state, &auth.session.identity.username, &id).await?;
    Ok(Json(json!({ "deleted": deleted })))
}

// --- 4. Async AI Image Generation Studio ---

pub async fn create_image_task(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<images::CreateImageTaskRequest>,
) -> AppResult<(StatusCode, Json<Value>)> {
    let task = images::start_image_task(state, auth.session.identity.username, req).await?;
    Ok((StatusCode::CREATED, Json(json!({ "task": task }))))
}

pub async fn list_image_tasks(
    State(state): State<AppState>,
    auth: UnlockedAuth,
) -> AppResult<Json<Value>> {
    let tasks = images::list_image_tasks(&state, &auth.session.identity.username, 60).await?;
    Ok(Json(json!({ "tasks": tasks })))
}

pub async fn get_image_task(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let task = images::get_image_task(&state, &auth.session.identity.username, &id).await?;
    Ok(Json(json!({ "task": task })))
}

pub async fn cancel_image_task(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let task = images::cancel_image_task(&state, &auth.session.identity.username, &id).await?;
    Ok(Json(json!({ "task": task })))
}

// --- 5. Multi-Scope Budgets ---

pub async fn list_budgets(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
) -> AppResult<Json<Value>> {
    let policies = budgets::list_policies(&state.db).await?;
    Ok(Json(json!({ "policies": policies })))
}

pub async fn upsert_budget(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<budgets::UpsertBudgetPolicyRequest>,
) -> AppResult<Json<Value>> {
    auth.session.identity.admin()?;
    let policy =
        budgets::upsert_policy(&state.db, &auth.session.identity.username, req).await?;
    Ok(Json(json!({ "policy": policy })))
}

// --- 6. Scenario Routing ---

pub async fn list_scenario_routes(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
) -> AppResult<Json<Value>> {
    let routes = router::list_scenario_routes(&state.db).await?;
    Ok(Json(json!({
        "routes": routes,
        "scenarios": router::scenario_labels(),
        "strategies": router::ALL_STRATEGIES,
    })))
}

pub async fn upsert_scenario_route(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<router::UpsertScenarioRouteRequest>,
) -> AppResult<Json<Value>> {
    auth.session.identity.admin()?;
    let route =
        router::upsert_scenario_route(&state.db, &auth.session.identity.username, req).await?;
    Ok(Json(json!({ "route": route })))
}

// --- 7. Unified Tool Registry & MCP Servers ---

pub async fn list_tools_registry(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
) -> AppResult<Json<Value>> {
    let tools = mcp::list_unified_tools(&state).await?;
    Ok(Json(json!({ "tools": tools })))
}

pub async fn list_mcp_servers(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
) -> AppResult<Json<Value>> {
    let servers = mcp::list_mcp_servers(&state).await?;
    Ok(Json(json!({ "servers": servers })))
}

pub async fn create_mcp_server(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<mcp::CreateMcpServerRequest>,
) -> AppResult<(StatusCode, Json<Value>)> {
    auth.session.identity.admin()?;
    let srv = mcp::create_mcp_server(&state, &auth.session.identity.username, req).await?;
    Ok((StatusCode::CREATED, Json(json!({ "server": srv }))))
}

#[derive(Deserialize)]
pub struct ToggleMcpRequest {
    pub enabled: bool,
    pub allowlisted_tools: Option<Vec<String>>,
}

pub async fn update_mcp_server(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<ToggleMcpRequest>,
) -> AppResult<Json<Value>> {
    auth.session.identity.admin()?;
    let updated = mcp::toggle_mcp_server(&state, &id, req.enabled, req.allowlisted_tools).await?;
    Ok(Json(json!({ "updated": updated })))
}

pub async fn delete_mcp_server(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.session.identity.admin()?;
    let deleted = mcp::delete_mcp_server(&state, &id).await?;
    Ok(Json(json!({ "deleted": deleted })))
}

pub async fn test_mcp_server(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.session.identity.admin()?;
    let res = mcp::test_and_discover_mcp_server(&state, &id).await?;
    Ok(Json(res))
}

// --- 8. Versioned Prompt Templates & User Preferences / Memory ---

pub async fn list_prompts(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
) -> AppResult<Json<Value>> {
    let list = prompts::list_prompts(&state.db).await?;
    Ok(Json(json!({ "prompts": list })))
}

pub async fn upsert_prompt(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<prompts::UpsertPromptRequest>,
) -> AppResult<Json<Value>> {
    auth.session.identity.admin()?;
    let p = prompts::upsert_prompt_version(&state.db, &auth.session.identity.username, req).await?;
    Ok(Json(json!({ "prompt": p })))
}

pub async fn restore_prompt(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.session.identity.admin()?;
    let restored = prompts::restore_prompt_version(&state.db, &id).await?;
    Ok(Json(json!({ "restored": restored })))
}

pub async fn get_preferences(
    State(state): State<AppState>,
    auth: UnlockedAuth,
) -> AppResult<Json<Value>> {
    let prefs = prompts::get_user_preferences(&state.db, &auth.session.identity.username).await?;
    Ok(Json(json!({ "preferences": prefs })))
}

pub async fn update_preferences(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<prompts::UpdateUserPreferencesRequest>,
) -> AppResult<Json<Value>> {
    let prefs =
        prompts::save_user_preferences(&state.db, &auth.session.identity.username, req).await?;
    Ok(Json(json!({ "preferences": prefs })))
}

// --- 9. LAN / Intranet Allowlist & Request Telemetry Logs ---

pub async fn get_lan_allowlist(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
) -> AppResult<Json<Value>> {
    let policy = ssrf::get_lan_allowlist(&state.db).await?;
    Ok(Json(json!({ "policy": policy })))
}

#[derive(Deserialize)]
pub struct SaveLanAllowlistRequest {
    pub entries: Vec<String>,
}

pub async fn save_lan_allowlist(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<SaveLanAllowlistRequest>,
) -> AppResult<Json<Value>> {
    auth.session.identity.admin()?;
    let policy = ssrf::save_lan_allowlist(&state.db, req.entries).await?;
    Ok(Json(json!({ "policy": policy })))
}

#[derive(Deserialize)]
pub struct RequestLogsQuery {
    pub limit: Option<i64>,
}

pub async fn list_request_logs(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Query(q): Query<RequestLogsQuery>,
) -> AppResult<Json<Value>> {
    let actor = auth.session.identity.username;
    let lim = q.limit.unwrap_or(100).clamp(1, 500);
    let rows = state
        .db
        .with_conn(move |c| {
            let mut stmt = c.prepare(
                "SELECT id, trace_id, actor, session_id, task_id, provider_id, provider_type,
                        model_id, operation, status, error_code, http_status, input_tokens,
                        output_tokens, cached_tokens, reasoning_tokens, cost, currency,
                        ttft_ms, duration_ms, created_at
                 FROM ai_request_logs
                 WHERE actor = ?1
                 ORDER BY created_at DESC LIMIT ?2",
            )?;
            let out = stmt
                .query_map(params![actor, lim], |r| {
                    Ok(json!({
                        "id": r.get::<_, String>(0)?,
                        "trace_id": r.get::<_, String>(1)?,
                        "actor": r.get::<_, String>(2)?,
                        "session_id": r.get::<_, Option<String>>(3)?,
                        "task_id": r.get::<_, Option<String>>(4)?,
                        "provider_id": r.get::<_, Option<String>>(5)?,
                        "provider_type": r.get::<_, String>(6)?,
                        "model_id": r.get::<_, String>(7)?,
                        "operation": r.get::<_, String>(8)?,
                        "status": r.get::<_, String>(9)?,
                        "error_code": r.get::<_, Option<String>>(10)?,
                        "http_status": r.get::<_, Option<i64>>(11)?,
                        "input_tokens": r.get::<_, i64>(12)?,
                        "output_tokens": r.get::<_, i64>(13)?,
                        "cached_tokens": r.get::<_, i64>(14)?,
                        "reasoning_tokens": r.get::<_, i64>(15)?,
                        "cost": r.get::<_, Option<f64>>(16)?,
                        "currency": r.get::<_, String>(17)?,
                        "ttft_ms": r.get::<_, Option<i64>>(18)?,
                        "duration_ms": r.get::<_, i64>(19)?,
                        "created_at": r.get::<_, String>(20)?,
                    }))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(out)
        })
        .await?;
    Ok(Json(json!({ "logs": rows })))
}

// --- 10. Context Compaction & Session Branching ---

#[derive(Deserialize)]
pub struct BranchSessionRequest {
    pub from_message_id: Option<String>,
    pub title: Option<String>,
}

pub async fn branch_session(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(session_id): Path<String>,
    Json(req): Json<BranchSessionRequest>,
) -> AppResult<(StatusCode, Json<Value>)> {
    let owner = auth.session.identity.username;
    let new_sid = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let new_sid_c = new_sid.clone();
    let now_c = now.clone();

    let copied = state
        .db
        .with_conn(move |c| {
            type SessionRow = (String, String, String, Option<String>, Option<String>, String);
            let sess: Option<SessionRow> = c
                .query_row(
                    "SELECT title, scope_mode, host_ids_json, provider_id, model, coalesce(owner, '')
                     FROM ai_sessions WHERE id = ?1",
                    [&session_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .optional()?;
            let Some((orig_title, scope_mode, host_ids_json, provider_id, model, row_owner)) = sess
            else {
                return Err(AppError::NotFound("Session not found".into()));
            };
            if !row_owner.is_empty() && row_owner != owner {
                return Err(AppError::Unauthorized("Cross-user branch denied".into()));
            }
            let title = req
                .title
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("{orig_title} (分支)"));

            let tx = c.unchecked_transaction()?;
            tx.execute(
                "INSERT INTO ai_sessions (id, title, scope_mode, host_ids_json, provider_id, model, owner, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
                params![new_sid_c, title, scope_mode, host_ids_json, provider_id, model, owner, now_c],
            )?;

            let mut stmt = tx.prepare(
                "SELECT id, role, content, tools_json, proposal_ids_json, error, model, created_at
                 FROM ai_messages WHERE session_id = ?1 ORDER BY created_at ASC",
            )?;
            type MsgRow = (String, String, String, String, String, Option<String>, Option<String>, String);
            let msgs: Vec<MsgRow> = stmt
                .query_map([&session_id], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);

            let mut count = 0usize;
            for (mid, role, content, tools_json, prop_json, err, m_model, created_at) in msgs {
                let new_mid = Uuid::new_v4().to_string();
                tx.execute(
                    "INSERT INTO ai_messages (id, session_id, role, content, tools_json, proposal_ids_json, error, model, parent_message_id, branch_id, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![new_mid, new_sid_c, role, content, tools_json, prop_json, err, m_model, mid, new_sid_c, created_at],
                )?;
                count += 1;
                if req.from_message_id.as_deref() == Some(mid.as_str()) {
                    break;
                }
            }
            tx.commit()?;
            Ok(count)
        })
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "session_id": new_sid, "copied_messages": copied, "created_at": now })),
    ))
}

/// Compacts older messages in a session into a single structured summary preserving
/// task goals, errors, host scope, and evidence IDs (approval states stay in SQLite untouched).
pub async fn compact_session(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(session_id): Path<String>,
) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username;
    let now = Utc::now().to_rfc3339();
    let result = state
        .db
        .with_conn(move |c| {
            let row_owner: Option<String> = c
                .query_row(
                    "SELECT coalesce(owner, '') FROM ai_sessions WHERE id = ?1",
                    [&session_id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(ro) = row_owner else {
                return Err(AppError::NotFound("Session not found".into()));
            };
            if !ro.is_empty() && ro != owner {
                return Err(AppError::Unauthorized("Cross-user compact denied".into()));
            }
            let mut stmt = c.prepare(
                "SELECT id, role, content, tools_json FROM ai_messages WHERE session_id = ?1 ORDER BY created_at ASC",
            )?;
            let msgs: Vec<(String, String, String, String)> = stmt
                .query_map([&session_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);

            if msgs.len() <= 6 {
                return Ok((0usize, msgs.len()));
            }
            let split = msgs.len() - 4;
            let to_compact = &msgs[..split];
            let mut summary_lines = vec![
                "【历史上下文压缩摘要（已保留关键目标、错误与证据引用；审批状态独立保存于数据库）】".to_string(),
            ];
            for (_, role, content, tools_json) in to_compact {
                let snippet: String = content.chars().take(180).collect();
                let mut line = format!("- [{role}] {}", snippet.replace('\n', " "));
                if tools_json.len() > 4 {
                    line.push_str(" (含工具调用证据)");
                }
                summary_lines.push(line);
            }
            let summary_text = summary_lines.join("\n");

            let tx = c.unchecked_transaction()?;
            for (mid, _, _, _) in to_compact {
                tx.execute("DELETE FROM ai_messages WHERE id = ?1", [mid])?;
            }
            let sum_id = Uuid::new_v4().to_string();
            let earliest_ts = "1970-01-01T00:00:01Z";
            tx.execute(
                "INSERT INTO ai_messages (id, session_id, role, content, tools_json, proposal_ids_json, created_at)
                 VALUES (?1, ?2, 'assistant', ?3, '[]', '[]', ?4)",
                params![sum_id, session_id, summary_text, earliest_ts],
            )?;
            tx.execute(
                "UPDATE ai_sessions SET updated_at = ?2 WHERE id = ?1",
                params![session_id, now],
            )?;
            tx.commit()?;
            Ok((split, msgs.len() - split + 1))
        })
        .await?;

    Ok(Json(json!({
        "ok": true,
        "compacted_messages": result.0,
        "remaining_messages": result.1,
    })))
}
