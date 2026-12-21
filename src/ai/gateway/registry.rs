//! ModelRegistry, CapabilityRegistry (4-level precedence) & Versioned PriceRegistry.

use std::collections::BTreeMap;

use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::catalog::builtin_model_meta;
use super::{ALL_CAPABILITIES, CapabilityMap, CapabilitySource, CapabilityState, ResolvedCapability};
use crate::db::Database;
use crate::db::models::ProviderType;
use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelPriceSnapshot {
    pub id: String,
    pub model_pk: String,
    pub version: i64,
    pub input_price: f64,
    pub output_price: f64,
    pub cached_input_price: Option<f64>,
    pub image_price: Option<f64>,
    pub audio_price: Option<f64>,
    pub video_price: Option<f64>,
    pub currency: String,
    pub effective_from: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegisteredModelDto {
    pub id: String,
    pub provider_id: String,
    pub provider_name: String,
    pub provider_type: ProviderType,
    pub model_id: String,
    pub display_name: String,
    pub description: String,
    pub context_window: Option<i64>,
    pub max_output_tokens: Option<i64>,
    pub max_image_count: Option<i64>,
    pub max_upload_size: Option<i64>,
    pub supported_mime_types: Vec<String>,
    pub supported_image_sizes: Vec<String>,
    pub supported_parameters: Value,
    pub enabled: bool,
    pub priority: i64,
    pub is_default: bool,
    pub starred: bool,
    pub last_verified_at: Option<String>,
    pub capabilities: CapabilityMap,
    pub price: Option<ModelPriceSnapshot>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertModelRequest {
    pub provider_id: String,
    pub model_id: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub context_window: Option<i64>,
    pub max_output_tokens: Option<i64>,
    pub supported_image_sizes: Option<Vec<String>>,
    pub enabled: Option<bool>,
    pub priority: Option<i64>,
    pub is_default: Option<bool>,
    pub starred: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OverrideCapabilitiesRequest {
    pub capabilities: BTreeMap<String, CapabilityState>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SetPriceRequest {
    pub input_price: f64,
    pub output_price: f64,
    pub cached_input_price: Option<f64>,
    pub image_price: Option<f64>,
    pub audio_price: Option<f64>,
    pub video_price: Option<f64>,
    pub currency: Option<String>,
}

/// Ensures the primary `provider.model` exists in `ai_models` with conservative builtin defaults.
pub async fn ensure_provider_primary_model(
    db: &Database,
    provider_id: &str,
    provider_type: ProviderType,
    model_id: &str,
) -> AppResult<String> {
    if model_id.trim().is_empty() {
        return Ok(String::new());
    }
    upsert_model(
        db,
        provider_type,
        UpsertModelRequest {
            provider_id: provider_id.to_string(),
            model_id: model_id.trim().to_string(),
            display_name: None,
            description: None,
            context_window: None,
            max_output_tokens: None,
            supported_image_sizes: None,
            enabled: Some(true),
            priority: None,
            is_default: None,
            starred: None,
        },
        CapabilitySource::BuiltinCatalog,
    )
    .await
}

pub async fn upsert_model(
    db: &Database,
    provider_type: ProviderType,
    req: UpsertModelRequest,
    meta_source: CapabilitySource,
) -> AppResult<String> {
    let model_id = req.model_id.trim().to_string();
    if model_id.is_empty() || model_id.len() > 200 {
        return Err(AppError::BadRequest("Invalid model_id".into()));
    }
    let builtin = builtin_model_meta(provider_type, &model_id);
    let now = Utc::now().to_rfc3339();
    let display = req
        .display_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| model_id.clone());
    let desc = req.description.unwrap_or_default();
    let ctx = req.context_window.or(builtin.context_window);
    let max_out = req.max_output_tokens.or(builtin.max_output_tokens);
    let sizes = req
        .supported_image_sizes
        .unwrap_or(builtin.supported_image_sizes);
    let sizes_json = serde_json::to_string(&sizes)?;
    let enabled = req.enabled.unwrap_or(true);
    let priority = req.priority.unwrap_or(100);
    let is_default = req.is_default.unwrap_or(false);
    let starred = req.starred.unwrap_or(false);

    db.with_conn(move |c| {
        let tx = c.unchecked_transaction()?;
        if is_default {
            tx.execute("UPDATE ai_models SET is_default = 0", [])?;
        }
        let existing_id: Option<String> = tx
            .query_row(
                "SELECT id FROM ai_models WHERE provider_id = ?1 AND model_id = ?2",
                params![req.provider_id, model_id],
                |r| r.get(0),
            )
            .optional()?;
        let pk = if let Some(eid) = existing_id {
            tx.execute(
                "UPDATE ai_models SET
                    display_name = ?2,
                    description = CASE WHEN ?3 <> '' THEN ?3 ELSE description END,
                    context_window = COALESCE(?4, context_window),
                    max_output_tokens = COALESCE(?5, max_output_tokens),
                    supported_image_sizes_json = CASE WHEN ?6 <> '[]' THEN ?6 ELSE supported_image_sizes_json END,
                    enabled = ?7,
                    priority = ?8,
                    is_default = CASE WHEN ?9 = 1 THEN 1 ELSE is_default END,
                    starred = CASE WHEN ?10 = 1 THEN 1 ELSE starred END,
                    updated_at = ?11
                 WHERE id = ?1",
                params![
                    eid,
                    display,
                    desc,
                    ctx,
                    max_out,
                    sizes_json,
                    i64::from(enabled),
                    priority,
                    i64::from(is_default),
                    i64::from(starred),
                    now,
                ],
            )?;
            eid
        } else {
            let new_id = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO ai_models (
                    id, provider_id, model_id, display_name, description, context_window,
                    max_output_tokens, supported_image_sizes_json, enabled, priority, is_default,
                    starred, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)",
                params![
                    new_id,
                    req.provider_id,
                    model_id,
                    display,
                    desc,
                    ctx,
                    max_out,
                    sizes_json,
                    i64::from(enabled),
                    priority,
                    i64::from(is_default),
                    i64::from(starred),
                    now,
                ],
            )?;
            new_id
        };

        // Seed capabilities obeying 4-level precedence (never overwrite a higher-precedence source!)
        for (cap, resolved) in builtin.capabilities {
            let existing_src: Option<String> = tx
                .query_row(
                    "SELECT source FROM ai_model_capabilities WHERE model_pk = ?1 AND capability = ?2",
                    params![pk, cap],
                    |r| r.get(0),
                )
                .optional()?;
            let should_write = existing_src
                .as_deref()
                .map(|s| CapabilitySource::parse(s).precedence() <= meta_source.precedence())
                .unwrap_or(true);
            if should_write {
                tx.execute(
                    "INSERT INTO ai_model_capabilities (model_pk, capability, state, source, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(model_pk, capability) DO UPDATE SET
                        state = excluded.state,
                        source = excluded.source,
                        updated_at = excluded.updated_at",
                    params![pk, cap, resolved.state.as_str(), meta_source.as_str(), now],
                )?;
            }
        }

        // Seed version 1 default price if none exists and builtin catalog knows pricing
        let has_price: i64 = tx.query_row(
            "SELECT COUNT(*) FROM ai_model_prices WHERE model_pk = ?1",
            [&pk],
            |r| r.get(0),
        )?;
        if has_price == 0
            && (builtin.input_price_usd.is_some() || builtin.image_price_usd.is_some())
        {
            tx.execute(
                "INSERT INTO ai_model_prices (
                    id, model_pk, version, input_price, output_price, cached_input_price,
                    image_price, currency, effective_from, created_at
                 ) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, 'USD', ?7, ?7)",
                params![
                    Uuid::new_v4().to_string(),
                    pk,
                    builtin.input_price_usd.unwrap_or(0.0),
                    builtin.output_price_usd.unwrap_or(0.0),
                    builtin.cached_input_price_usd,
                    builtin.image_price_usd,
                    now,
                ],
            )?;
        }

        tx.commit()?;
        Ok(pk)
    })
    .await
}

pub async fn override_capabilities(
    db: &Database,
    model_pk: &str,
    req: OverrideCapabilitiesRequest,
) -> AppResult<()> {
    let pk = model_pk.to_string();
    let now = Utc::now().to_rfc3339();
    db.with_conn(move |c| {
        let exists: bool = c.query_row(
            "SELECT EXISTS(SELECT 1 FROM ai_models WHERE id = ?1)",
            [&pk],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(AppError::NotFound(format!("Model '{pk}' not found")));
        }
        let tx = c.unchecked_transaction()?;
        for (cap, state) in req.capabilities {
            if !ALL_CAPABILITIES.contains(&cap.as_str()) {
                return Err(AppError::BadRequest(format!("Unknown capability '{cap}'")));
            }
            tx.execute(
                "INSERT INTO ai_model_capabilities (model_pk, capability, state, source, updated_at)
                 VALUES (?1, ?2, ?3, 'manual_override', ?4)
                 ON CONFLICT(model_pk, capability) DO UPDATE SET
                    state = excluded.state,
                    source = 'manual_override',
                    updated_at = excluded.updated_at",
                params![pk, cap, state.as_str(), now],
            )?;
        }
        tx.commit()?;
        Ok(())
    })
    .await
}

pub async fn set_model_price(
    db: &Database,
    model_pk: &str,
    req: SetPriceRequest,
) -> AppResult<ModelPriceSnapshot> {
    let currency = req
        .currency
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| matches!(s.as_str(), "USD" | "CNY"))
        .unwrap_or_else(|| "USD".to_string());
    if !req.input_price.is_finite()
        || req.input_price < 0.0
        || !req.output_price.is_finite()
        || req.output_price < 0.0
    {
        return Err(AppError::BadRequest("Prices must be non-negative finite numbers".into()));
    }
    let pk = model_pk.to_string();
    let now = Utc::now().to_rfc3339();
    db.with_conn(move |c| {
        let next_ver: i64 = c.query_row(
            "SELECT COALESCE(MAX(version), 0) + 1 FROM ai_model_prices WHERE model_pk = ?1",
            [&pk],
            |r| r.get(0),
        )?;
        let id = Uuid::new_v4().to_string();
        c.execute(
            "INSERT INTO ai_model_prices (
                id, model_pk, version, input_price, output_price, cached_input_price,
                image_price, audio_price, video_price, currency, effective_from, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
            params![
                id,
                pk,
                next_ver,
                req.input_price,
                req.output_price,
                req.cached_input_price,
                req.image_price,
                req.audio_price,
                req.video_price,
                currency,
                now,
            ],
        )?;
        Ok(ModelPriceSnapshot {
            id,
            model_pk: pk,
            version: next_ver,
            input_price: req.input_price,
            output_price: req.output_price,
            cached_input_price: req.cached_input_price,
            image_price: req.image_price,
            audio_price: req.audio_price,
            video_price: req.video_price,
            currency,
            effective_from: now,
        })
    })
    .await
}

pub async fn list_models(
    db: &Database,
    provider_filter: Option<String>,
) -> AppResult<Vec<RegisteredModelDto>> {
    db.with_conn(move |c| {
        let mut stmt = c.prepare(
            "SELECT m.id, m.provider_id, p.name, coalesce(p.gateway, p.provider_type),
                    m.model_id, m.display_name, m.description, m.context_window,
                    m.max_output_tokens, m.max_image_count, m.max_upload_size,
                    m.supported_mime_types_json, m.supported_image_sizes_json,
                    m.supported_parameters_json, m.enabled, m.priority, m.is_default,
                    m.starred, m.last_verified_at
             FROM ai_models m
             JOIN ai_providers p ON p.id = m.provider_id
             WHERE (?1 IS NULL OR m.provider_id = ?1)
             ORDER BY m.is_default DESC, m.starred DESC, m.priority ASC, m.display_name COLLATE NOCASE ASC",
        )?;
        let rows = stmt
            .query_map(params![provider_filter], |r| {
                let pt_s: String = r.get(3)?;
                let mime_s: String = r.get(11)?;
                let size_s: String = r.get(12)?;
                let param_s: String = r.get(13)?;
                Ok(RegisteredModelDto {
                    id: r.get(0)?,
                    provider_id: r.get(1)?,
                    provider_name: r.get(2)?,
                    provider_type: ProviderType::parse(&pt_s).unwrap_or(ProviderType::Openai),
                    model_id: r.get(4)?,
                    display_name: r.get(5)?,
                    description: r.get(6)?,
                    context_window: r.get(7)?,
                    max_output_tokens: r.get(8)?,
                    max_image_count: r.get(9)?,
                    max_upload_size: r.get(10)?,
                    supported_mime_types: serde_json::from_str(&mime_s).unwrap_or_default(),
                    supported_image_sizes: serde_json::from_str(&size_s).unwrap_or_default(),
                    supported_parameters: serde_json::from_str(&param_s).unwrap_or_else(|_| json!({})),
                    enabled: r.get::<_, i64>(14)? != 0,
                    priority: r.get(15)?,
                    is_default: r.get::<_, i64>(16)? != 0,
                    starred: r.get::<_, i64>(17)? != 0,
                    last_verified_at: r.get(18)?,
                    capabilities: BTreeMap::new(),
                    price: None,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut cap_stmt = c.prepare(
            "SELECT capability, state, source FROM ai_model_capabilities WHERE model_pk = ?1",
        )?;
        let mut price_stmt = c.prepare(
            "SELECT id, model_pk, version, input_price, output_price, cached_input_price,
                    image_price, audio_price, video_price, currency, effective_from
             FROM ai_model_prices WHERE model_pk = ?1 ORDER BY version DESC LIMIT 1",
        )?;

        let mut out = Vec::with_capacity(rows.len());
        for mut m in rows {
            let caps = cap_stmt
                .query_map([&m.id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        ResolvedCapability {
                            state: CapabilityState::parse(&r.get::<_, String>(1)?),
                            source: CapabilitySource::parse(&r.get::<_, String>(2)?),
                        },
                    ))
                })?
                .collect::<Result<BTreeMap<_, _>, _>>()?;
            m.capabilities = if caps.is_empty() {
                builtin_model_meta(m.provider_type, &m.model_id).capabilities
            } else {
                caps
            };
            m.price = price_stmt
                .query_row([&m.id], |r| {
                    Ok(ModelPriceSnapshot {
                        id: r.get(0)?,
                        model_pk: r.get(1)?,
                        version: r.get(2)?,
                        input_price: r.get(3)?,
                        output_price: r.get(4)?,
                        cached_input_price: r.get(5)?,
                        image_price: r.get(6)?,
                        audio_price: r.get(7)?,
                        video_price: r.get(8)?,
                        currency: r.get(9)?,
                        effective_from: r.get(10)?,
                    })
                })
                .optional()?;
            out.push(m);
        }
        Ok(out)
    })
    .await
}

/// Resolves capabilities and context window for a `(provider_id, model_id)` pair,
/// falling back cleanly to the conservative built-in catalog if not yet persisted.
pub async fn resolve_model_profile(
    db: &Database,
    provider_id: &str,
    provider_type: ProviderType,
    model_id: &str,
) -> (Option<i64>, CapabilityMap, Option<ModelPriceSnapshot>) {
    let pid = provider_id.to_string();
    let mid = model_id.to_string();
    let found = db
        .with_conn(move |c| {
            let row: Option<(String, Option<i64>)> = c
                .query_row(
                    "SELECT id, context_window FROM ai_models WHERE provider_id = ?1 AND model_id = ?2",
                    params![pid, mid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((pk, ctx)) = row else {
                return Ok(None);
            };
            let mut cap_stmt = c.prepare(
                "SELECT capability, state, source FROM ai_model_capabilities WHERE model_pk = ?1",
            )?;
            let caps = cap_stmt
                .query_map([&pk], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        ResolvedCapability {
                            state: CapabilityState::parse(&r.get::<_, String>(1)?),
                            source: CapabilitySource::parse(&r.get::<_, String>(2)?),
                        },
                    ))
                })?
                .collect::<Result<BTreeMap<_, _>, _>>()?;
            let price = c
                .query_row(
                    "SELECT id, model_pk, version, input_price, output_price, cached_input_price,
                            image_price, audio_price, video_price, currency, effective_from
                     FROM ai_model_prices WHERE model_pk = ?1 ORDER BY version DESC LIMIT 1",
                    [&pk],
                    |r| {
                        Ok(ModelPriceSnapshot {
                            id: r.get(0)?,
                            model_pk: r.get(1)?,
                            version: r.get(2)?,
                            input_price: r.get(3)?,
                            output_price: r.get(4)?,
                            cached_input_price: r.get(5)?,
                            image_price: r.get(6)?,
                            audio_price: r.get(7)?,
                            video_price: r.get(8)?,
                            currency: r.get(9)?,
                            effective_from: r.get(10)?,
                        })
                    },
                )
                .optional()?;
            Ok(Some((ctx, caps, price)))
        })
        .await
        .ok()
        .flatten();

    let builtin = builtin_model_meta(provider_type, model_id);
    if let Some((ctx, caps, price)) = found {
        let merged = if caps.is_empty() {
            builtin.capabilities
        } else {
            caps
        };
        (ctx.or(builtin.context_window), merged, price)
    } else {
        (builtin.context_window, builtin.capabilities, None)
    }
}

pub fn check_capability(
    caps: &CapabilityMap,
    model_id: &str,
    capability: &str,
) -> Result<(), Box<super::StructuredGatewayError>> {
    match caps.get(capability).map(|c| c.state) {
        Some(CapabilityState::Unsupported) => {
            Err(Box::new(super::StructuredGatewayError::capability_not_supported(
                model_id, capability,
            )))
        }
        _ => Ok(()),
    }
}
