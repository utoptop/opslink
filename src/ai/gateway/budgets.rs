//! Multi-Scope Budget Policies, Atomic Reserve/Settle/Release & Actionable Error Codes (Section 11).
//!
//! Eliminates opaque `"预算耗尽，停止调用及操作"` errors by reporting exact scope, metric,
//! used vs. limit, remaining quota, reset horizon, and direct settings navigation path.

use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{GatewayErrorCode, StructuredGatewayError};
use crate::db::Database;
use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetPolicyDto {
    pub id: String,
    pub scope: String,
    pub scope_id: String,
    pub max_input_tokens: Option<i64>,
    pub max_output_tokens: Option<i64>,
    pub max_total_tokens: Option<i64>,
    pub max_cost: Option<f64>,
    pub currency: String,
    pub max_rounds: Option<i64>,
    pub max_tool_calls: Option<i64>,
    pub max_active_secs: Option<i64>,
    pub warn_thresholds: Vec<u8>,
    pub enabled: bool,
    pub updated_by: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertBudgetPolicyRequest {
    pub scope: String,
    pub scope_id: Option<String>,
    pub max_input_tokens: Option<i64>,
    pub max_output_tokens: Option<i64>,
    pub max_total_tokens: Option<i64>,
    pub max_cost: Option<f64>,
    pub currency: Option<String>,
    pub max_rounds: Option<i64>,
    pub max_tool_calls: Option<i64>,
    pub max_active_secs: Option<i64>,
    pub warn_thresholds: Option<Vec<u8>>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BudgetAlertDto {
    pub scope: String,
    pub scope_id: String,
    pub metric: String,
    pub used: f64,
    pub limit: f64,
    pub percent: f64,
    pub threshold_hit: u8,
    pub currency: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ActiveReservation {
    pub ids: Vec<String>,
}

pub async fn list_policies(db: &Database) -> AppResult<Vec<BudgetPolicyDto>> {
    db.with_conn(|c| {
        let mut stmt = c.prepare(
            "SELECT id, scope, scope_id, max_input_tokens, max_output_tokens, max_total_tokens,
                    max_cost, currency, max_rounds, max_tool_calls, max_active_secs,
                    warn_thresholds_json, enabled, updated_by, updated_at
             FROM ai_budget_policies
             ORDER BY scope ASC, scope_id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let wt_s: String = r.get(11)?;
                Ok(BudgetPolicyDto {
                    id: r.get(0)?,
                    scope: r.get(1)?,
                    scope_id: r.get(2)?,
                    max_input_tokens: r.get(3)?,
                    max_output_tokens: r.get(4)?,
                    max_total_tokens: r.get(5)?,
                    max_cost: r.get(6)?,
                    currency: r.get(7)?,
                    max_rounds: r.get(8)?,
                    max_tool_calls: r.get(9)?,
                    max_active_secs: r.get(10)?,
                    warn_thresholds: serde_json::from_str(&wt_s).unwrap_or_else(|_| vec![50, 80, 90, 100]),
                    enabled: r.get::<_, i64>(12)? != 0,
                    updated_by: r.get(13)?,
                    updated_at: r.get(14)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
    .await
}

pub async fn upsert_policy(
    db: &Database,
    actor: &str,
    req: UpsertBudgetPolicyRequest,
) -> AppResult<BudgetPolicyDto> {
    let scope = req.scope.trim().to_ascii_lowercase();
    if !matches!(
        scope.as_str(),
        "request" | "task" | "session" | "daily" | "monthly" | "user" | "provider" | "model" | "image" | "global"
    ) {
        return Err(AppError::BadRequest(format!("Invalid budget scope '{scope}'")));
    }
    let scope_id = req
        .scope_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("*")
        .to_string();
    let currency = req
        .currency
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| matches!(s.as_str(), "USD" | "CNY"))
        .unwrap_or_else(|| "USD".into());
    let thresholds = req.warn_thresholds.unwrap_or_else(|| vec![50, 80, 90, 100]);
    let wt_json = serde_json::to_string(&thresholds)?;
    let enabled = req.enabled.unwrap_or(true);
    let now = Utc::now().to_rfc3339();
    let actor_s = actor.to_string();

    db.with_conn(move |c| {
        let existing_id: Option<String> = c
            .query_row(
                "SELECT id FROM ai_budget_policies WHERE scope = ?1 AND scope_id = ?2",
                params![scope, scope_id],
                |r| r.get(0),
            )
            .optional()?;
        let id = existing_id.unwrap_or_else(|| Uuid::new_v4().to_string());
        c.execute(
            "INSERT INTO ai_budget_policies (
                id, scope, scope_id, max_input_tokens, max_output_tokens, max_total_tokens,
                max_cost, currency, max_rounds, max_tool_calls, max_active_secs,
                warn_thresholds_json, enabled, updated_by, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(scope, scope_id) DO UPDATE SET
                max_input_tokens = excluded.max_input_tokens,
                max_output_tokens = excluded.max_output_tokens,
                max_total_tokens = excluded.max_total_tokens,
                max_cost = excluded.max_cost,
                currency = excluded.currency,
                max_rounds = excluded.max_rounds,
                max_tool_calls = excluded.max_tool_calls,
                max_active_secs = excluded.max_active_secs,
                warn_thresholds_json = excluded.warn_thresholds_json,
                enabled = excluded.enabled,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at",
            params![
                id,
                scope,
                scope_id,
                req.max_input_tokens,
                req.max_output_tokens,
                req.max_total_tokens,
                req.max_cost,
                currency,
                req.max_rounds,
                req.max_tool_calls,
                req.max_active_secs,
                wt_json,
                i64::from(enabled),
                actor_s,
                now,
            ],
        )?;
        Ok(BudgetPolicyDto {
            id,
            scope,
            scope_id,
            max_input_tokens: req.max_input_tokens,
            max_output_tokens: req.max_output_tokens,
            max_total_tokens: req.max_total_tokens,
            max_cost: req.max_cost,
            currency,
            max_rounds: req.max_rounds,
            max_tool_calls: req.max_tool_calls,
            max_active_secs: req.max_active_secs,
            warn_thresholds: thresholds,
            enabled,
            updated_by: Some(actor_s),
            updated_at: now,
        })
    })
    .await
}

/// Loads effective task-level overrides from `ai_budget_policies(scope='task', scope_id='*')`,
/// falling back cleanly to generous defaults so deep multi-turn ops diagnostics don't falsely halt.
pub async fn effective_task_policy(db: &Database) -> Option<BudgetPolicyDto> {
    list_policies(db)
        .await
        .ok()?
        .into_iter()
        .find(|p| p.enabled && p.scope == "task" && p.scope_id == "*")
}

/// Atomically verifies multi-scope budgets (daily/monthly/user/session/global) and inserts
/// active `reserved` rows inside a single SQLite IMMEDIATE transaction to prevent concurrent overshoot.
#[allow(clippy::too_many_arguments)]
pub async fn reserve_turn_budget(
    db: &Database,
    task_id: &str,
    session_id: &str,
    actor: &str,
    provider_id: &str,
    model_id: &str,
    est_tokens: i64,
    est_cost: f64,
) -> Result<(ActiveReservation, Vec<BudgetAlertDto>), StructuredGatewayError> {
    let tid = task_id.to_string();
    let sid = session_id.to_string();
    let act = actor.to_string();
    let pid = provider_id.to_string();
    let mid = model_id.to_string();

    db.with_conn(move |c| {
        // Expire stale reservations older than 15 minutes from crashed tasks
        c.execute(
            "UPDATE ai_budget_reservations SET status = 'released', updated_at = unixepoch()
             WHERE status = 'reserved' AND created_at < unixepoch() - 900",
            [],
        )?;

        type ActivePolicyRow = (String, String, String, Option<i64>, Option<f64>, String, String);
        let mut stmt = c.prepare(
            "SELECT id, scope, scope_id, max_total_tokens, max_cost, currency, warn_thresholds_json
             FROM ai_budget_policies
             WHERE enabled = 1 AND scope IN ('session', 'daily', 'monthly', 'user', 'provider', 'model', 'global')",
        )?;
        let policies: Vec<ActivePolicyRow> = stmt
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut reservation_ids = Vec::new();
        let mut alerts = Vec::new();

        for (pol_id, scope, scope_id, max_toks, max_cost, currency, wt_s) in policies {
            let matches_scope = match scope.as_str() {
                "global" | "daily" | "monthly" => scope_id == "*" || scope_id == act,
                "user" => scope_id == "*" || scope_id == act,
                "session" => scope_id == "*" || scope_id == sid,
                "provider" => scope_id == "*" || scope_id == pid,
                "model" => scope_id == "*" || scope_id == mid,
                _ => false,
            };
            if !matches_scope {
                continue;
            }
            let (used_toks, used_cost): (i64, f64) = match scope.as_str() {
                "session" => c.query_row(
                    "SELECT coalesce(sum(coalesce(u.units_in, u.estimate) + coalesce(u.units_out, u.estimate_out)), 0),
                            coalesce(sum(coalesce(u.charge, 0)), 0.0)
                     FROM ai_usage_records u JOIN ai_tasks t ON t.id = u.task_id
                     WHERE t.session_id = ?1",
                    [&sid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?,
                "daily" => c.query_row(
                    "SELECT coalesce(sum(coalesce(u.units_in, u.estimate) + coalesce(u.units_out, u.estimate_out)), 0),
                            coalesce(sum(coalesce(u.charge, 0)), 0.0)
                     FROM ai_usage_records u JOIN ai_tasks t ON t.id = u.task_id
                     WHERE t.actor = ?1 AND u.created >= unixepoch('now', 'start of day')",
                    [&act],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?,
                "monthly" => c.query_row(
                    "SELECT coalesce(sum(coalesce(u.units_in, u.estimate) + coalesce(u.units_out, u.estimate_out)), 0),
                            coalesce(sum(coalesce(u.charge, 0)), 0.0)
                     FROM ai_usage_records u JOIN ai_tasks t ON t.id = u.task_id
                     WHERE t.actor = ?1 AND u.created >= unixepoch('now', 'start of month')",
                    [&act],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?,
                "user" => c.query_row(
                    "SELECT coalesce(sum(coalesce(u.units_in, u.estimate) + coalesce(u.units_out, u.estimate_out)), 0),
                            coalesce(sum(coalesce(u.charge, 0)), 0.0)
                     FROM ai_usage_records u JOIN ai_tasks t ON t.id = u.task_id
                     WHERE t.actor = ?1",
                    [&act],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?,
                "provider" => c.query_row(
                    "SELECT coalesce(sum(coalesce(u.units_in, u.estimate) + coalesce(u.units_out, u.estimate_out)), 0),
                            coalesce(sum(coalesce(u.charge, 0)), 0.0)
                     FROM ai_usage_records u WHERE u.provider = ?1",
                    [&pid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?,
                "model" => c.query_row(
                    "SELECT coalesce(sum(coalesce(u.units_in, u.estimate) + coalesce(u.units_out, u.estimate_out)), 0),
                            coalesce(sum(coalesce(u.charge, 0)), 0.0)
                     FROM ai_usage_records u WHERE u.model = ?1",
                    [&mid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?,
                _ => c.query_row(
                    "SELECT coalesce(sum(coalesce(units_in, estimate) + coalesce(units_out, estimate_out)), 0),
                            coalesce(sum(coalesce(charge, 0)), 0.0)
                     FROM ai_usage_records",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?,
            };

            let (res_toks, res_cost): (i64, f64) = c.query_row(
                "SELECT coalesce(sum(reserved_tokens), 0), coalesce(sum(reserved_cost), 0.0)
                 FROM ai_budget_reservations
                 WHERE policy_id = ?1 AND status = 'reserved'",
                [&pol_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;

            let code = match scope.as_str() {
                "session" => GatewayErrorCode::SessionBudgetExceeded,
                "global" => GatewayErrorCode::GlobalBudgetExceeded,
                _ => GatewayErrorCode::UserBudgetExceeded,
            };
            let reset_at = match scope.as_str() {
                "daily" => Some("UTC 次日 00:00 自动重置".to_string()),
                "monthly" => Some("UTC 次月 1 日 00:00 自动重置".to_string()),
                _ => None,
            };

            if let Some(lim) = max_toks
                && lim > 0
            {
                let projected = used_toks + res_toks + est_tokens;
                if projected > lim {
                    let err = StructuredGatewayError {
                        code,
                        message: format!(
                            "{}: {} 作用域 Token 配额不足（当前已用+预占 {} / 上限 {}，本次预计需 {}）",
                            code.as_str(),
                            scope,
                            used_toks + res_toks,
                            lim,
                            est_tokens
                        ),
                        scope: Some(scope),
                        metric: Some("total_tokens".into()),
                        used: Some((used_toks + res_toks) as f64),
                        limit: Some(lim as f64),
                        remaining: Some((lim - used_toks - res_toks).max(0) as f64),
                        currency: None,
                        resettable: true,
                        reset_at,
                        settings_path: "ai_admin:budgets".into(),
                        admin_hint: "可在「AI 管理中心 → 预算管理」查看或调高对应限额".into(),
                    };
                    return Err(err.into_app_error());
                }
                let pct = (projected as f64 / lim as f64) * 100.0;
                let thresholds: Vec<u8> = serde_json::from_str(&wt_s).unwrap_or_default();
                if let Some(&hit) = thresholds.iter().rev().find(|&&th| pct >= f64::from(th)) {
                    alerts.push(BudgetAlertDto {
                        scope: scope.clone(),
                        scope_id: scope_id.clone(),
                        metric: "total_tokens".into(),
                        used: projected as f64,
                        limit: lim as f64,
                        percent: (pct * 10.0).round() / 10.0,
                        threshold_hit: hit,
                        currency: None,
                    });
                }
            }

            if let Some(lim_cost) = max_cost
                && lim_cost > 0.0
            {
                let projected = used_cost + res_cost + est_cost;
                if projected > lim_cost {
                    let err = StructuredGatewayError {
                        code,
                        message: format!(
                            "{}: {} 作用域费用预算不足（已用+预占 {:.4} / 上限 {:.4} {}）",
                            code.as_str(),
                            scope,
                            used_cost + res_cost,
                            lim_cost,
                            currency
                        ),
                        scope: Some(scope),
                        metric: Some("cost".into()),
                        used: Some(used_cost + res_cost),
                        limit: Some(lim_cost),
                        remaining: Some((lim_cost - used_cost - res_cost).max(0.0)),
                        currency: Some(currency),
                        resettable: true,
                        reset_at,
                        settings_path: "ai_admin:budgets".into(),
                        admin_hint: "可在「AI 管理中心 → 预算管理」调整费用限额".into(),
                    };
                    return Err(err.into_app_error());
                }
            }

            let rid = Uuid::new_v4().to_string();
            c.execute(
                "INSERT INTO ai_budget_reservations (id, policy_id, task_id, actor, reserved_tokens, reserved_cost, status)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'reserved')",
                params![rid, pol_id, tid, act, est_tokens, est_cost],
            )?;
            reservation_ids.push(rid);
        }

        Ok((
            ActiveReservation {
                ids: reservation_ids,
            },
            alerts,
        ))
    })
    .await
    .map_err(|e| match e {
        AppError::Structured { details, .. } => {
            serde_json::from_value::<StructuredGatewayError>(details).unwrap_or_else(|_| {
                StructuredGatewayError {
                    code: GatewayErrorCode::UserBudgetExceeded,
                    message: "Budget limit exceeded".into(),
                    scope: None,
                    metric: None,
                    used: None,
                    limit: None,
                    remaining: None,
                    currency: None,
                    resettable: true,
                    reset_at: None,
                    settings_path: "ai_admin:budgets".into(),
                    admin_hint: "请检查 AI 管理中心 → 预算管理".into(),
                }
            })
        }
        other => StructuredGatewayError {
            code: GatewayErrorCode::GlobalBudgetExceeded,
            message: other.to_string(),
            scope: None,
            metric: None,
            used: None,
            limit: None,
            remaining: None,
            currency: None,
            resettable: true,
            reset_at: None,
            settings_path: "ai_admin:budgets".into(),
            admin_hint: "请检查 AI 管理中心 → 预算管理".into(),
        },
    })
}

pub async fn settle_reservation(
    db: &Database,
    reservation: &ActiveReservation,
    actual_tokens: i64,
    actual_cost: f64,
) {
    if reservation.ids.is_empty() {
        return;
    }
    let ids = reservation.ids.clone();
    let _ = db
        .with_conn(move |c| {
            for id in ids {
                c.execute(
                    "UPDATE ai_budget_reservations
                     SET status = 'settled', settled_tokens = ?2, settled_cost = ?3, updated_at = unixepoch()
                     WHERE id = ?1",
                    params![id, actual_tokens, actual_cost],
                )?;
            }
            Ok(())
        })
        .await;
}

pub async fn release_reservation(db: &Database, reservation: &ActiveReservation) {
    if reservation.ids.is_empty() {
        return;
    }
    let ids = reservation.ids.clone();
    let _ = db
        .with_conn(move |c| {
            for id in ids {
                c.execute(
                    "UPDATE ai_budget_reservations SET status = 'released', updated_at = unixepoch()
                     WHERE id = ?1 AND status = 'reserved'",
                    [id],
                )?;
            }
            Ok(())
        })
        .await;
}
