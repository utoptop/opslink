use std::collections::HashSet;
use std::time::Duration;

use axum::Json;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::response::Response;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use russh::ChannelMsg;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::error::{AppError, AppResult};
use crate::monitor::HostSnapshot;
use crate::monitor::docker::{
    DockerAction, inspect_container, open_container_logs_stream, run_container_action,
};
use crate::security::auth::{AuthSession, UnlockedAuth};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct HistoryQuery {
    pub limit: Option<usize>,
    /// Optional time window up to 30 days.
    pub range: Option<String>,
}

#[derive(Deserialize)]
pub struct FleetHistoryQuery {
    pub host_ids: Option<String>,
    /// Time window up to 30 days, defaulting to one hour.
    pub range: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContainerMemPoint {
    pub id: String,
    pub name: String,
    pub state: String,
    pub mem_mib: Option<f64>,
    pub mem_limit_mib: Option<f64>,
    pub mem_percent: Option<f64>,
    pub cpu_percent: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetHistoryPoint {
    pub sampled_at: String,
    pub cpu_percent: Option<f64>,
    pub mem_used_percent: f64,
    pub mem_used_kb: u64,
    pub mem_total_kb: u64,
    pub net_rx_bps: Option<f64>,
    pub net_tx_bps: Option<f64>,
    pub disk_max_percent: Option<f64>,
    pub docker_status: crate::monitor::models::DockerStatus,
    pub containers: Vec<ContainerMemPoint>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetHostHistory {
    pub host_id: String,
    pub name: String,
    pub hostname: String,
    pub connected: bool,
    #[serde(flatten)]
    pub collection: CollectionStatus,
    pub points: Vec<FleetHistoryPoint>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetHistoryResponse {
    pub range: String,
    pub generated_at: String,
    pub hosts: Vec<FleetHostHistory>,
}

fn parse_range_minutes(raw: &str) -> AppResult<(&'static str, i64)> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "5m" => Ok(("5m", 5)),
        "15m" => Ok(("15m", 15)),
        "1h" => Ok(("1h", 60)),
        "6h" => Ok(("6h", 360)),
        "24h" => Ok(("24h", 1440)),
        "7d" => Ok(("7d", 7 * 1440)),
        "14d" => Ok(("14d", 14 * 1440)),
        "30d" => Ok(("30d", 30 * 1440)),
        _ => Err(AppError::BadRequest(
            "Unsupported history range. Use 5m, 15m, 1h, 6h, 24h, 7d, 14d or 30d".into(),
        )),
    }
}

pub(crate) fn parse_docker_size_mib(token: &str) -> Option<f64> {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed == "--" {
        return None;
    }
    let idx = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    let num: f64 = trimmed[..idx].parse().ok()?;
    let unit = trimmed[idx..].trim().to_ascii_lowercase();
    let mib = match unit.as_str() {
        "b" | "" => num / (1024.0 * 1024.0),
        "kb" => num * 1000.0 / (1024.0 * 1024.0),
        "kib" => num / 1024.0,
        "mb" => num * 1_000_000.0 / (1024.0 * 1024.0),
        "mib" => num,
        "gb" => num * 1_000_000_000.0 / (1024.0 * 1024.0),
        "gib" => num * 1024.0,
        "tb" => num * 1_000_000_000_000.0 / (1024.0 * 1024.0),
        "tib" => num * 1024.0 * 1024.0,
        _ => return None,
    };
    Some(mib)
}

fn parse_docker_mem_usage(raw: Option<&str>) -> (Option<f64>, Option<f64>) {
    let Some(text) = raw else {
        return (None, None);
    };
    let mut parts = text.split('/');
    let used = parts.next().and_then(parse_docker_size_mib);
    let limit = parts.next().and_then(parse_docker_size_mib);
    (used, limit)
}

fn parse_percent_str(raw: Option<&str>) -> Option<f64> {
    raw?.trim()
        .trim_end_matches('%')
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
}

fn downsample_vec<T>(mut items: Vec<T>, max_points: usize) -> Vec<T> {
    if max_points == 1 {
        return items.pop().into_iter().collect();
    }
    if items.len() <= max_points || max_points < 2 {
        return items;
    }
    let n = items.len();
    let mut keep_indices = Vec::with_capacity(max_points);
    for i in 0..max_points {
        let idx = i * (n - 1) / (max_points - 1);
        keep_indices.push(idx);
    }
    let mut keep_set = vec![false; n];
    for idx in keep_indices {
        keep_set[idx] = true;
    }
    let mut out = Vec::with_capacity(max_points);
    for (idx, item) in items.drain(..).enumerate() {
        if keep_set[idx] {
            out.push(item);
        }
    }
    out
}

fn snapshot_to_fleet_point(snap: &HostSnapshot) -> FleetHistoryPoint {
    let disk_max = snap
        .disks
        .iter()
        .map(|d| d.used_percent)
        .fold(0.0f64, f64::max);
    let containers = snap
        .containers
        .iter()
        .map(|c| {
            let (mem_mib, mem_limit_mib) = parse_docker_mem_usage(c.mem_usage.as_deref());
            ContainerMemPoint {
                id: c.short_id.clone(),
                name: c.name.clone(),
                state: c.state.clone(),
                mem_mib,
                mem_limit_mib,
                mem_percent: parse_percent_str(c.mem_percent.as_deref()),
                cpu_percent: parse_percent_str(c.cpu_percent.as_deref()),
            }
        })
        .collect();
    FleetHistoryPoint {
        sampled_at: snap.sampled_at.clone(),
        cpu_percent: snap.cpu_percent,
        mem_used_percent: snap.mem_used_percent,
        mem_used_kb: snap.mem_used_kb,
        mem_total_kb: snap.mem_total_kb,
        net_rx_bps: snap.net_rx_bps,
        net_tx_bps: snap.net_tx_bps,
        disk_max_percent: (!snap.disks.is_empty()).then(|| (disk_max * 10.0).round() / 10.0),
        docker_status: snap.docker_status,
        containers,
    }
}

// Project one snapshot at a time. Fleet history only needs chart data and
// should not retain every decoded container and mount across the full range.
async fn history_window<T>(
    state: &AppState,
    id: &str,
    cutoff: &str,
    limit: usize,
    project: impl Fn(HostSnapshot) -> T,
) -> AppResult<Vec<T>> {
    let rows = state
        .db
        .list_host_metric_payloads_since(id.to_owned(), cutoff.to_owned(), limit)
        .await?;
    let mut newest = String::new();
    let mut points = Vec::with_capacity(rows.len() + 1);
    for raw in rows {
        if let Ok(snapshot) = serde_json::from_str::<HostSnapshot>(&raw)
            && snapshot.host_id == id
            && snapshot.sampled_at.as_str() >= cutoff
        {
            newest.clone_from(&snapshot.sampled_at);
            points.push(project(snapshot.normalize_cached()));
        }
    }
    if let Some(latest) = state
        .monitor
        .fresh_snapshot(id, state.config.monitor_bg_interval_secs)
        .await
        && latest.host_id == id
        && latest.sampled_at.as_str() >= cutoff
        && latest.sampled_at > newest
    {
        points.push(project(latest));
    }
    Ok(downsample_vec(points, limit))
}

pub async fn fleet_history(
    State(state): State<AppState>,
    auth: AuthSession,
    Query(query): Query<FleetHistoryQuery>,
) -> AppResult<Json<FleetHistoryResponse>> {
    auth.identity.admin()?;
    let (range_label, mins) = parse_range_minutes(query.range.as_deref().unwrap_or("1h"))?;
    let max_points = query.limit.unwrap_or(120).clamp(10, 360);
    let cutoff = (Utc::now() - chrono::Duration::minutes(mins)).to_rfc3339();

    let all_hosts = state.db.list_hosts().await?;
    let filter_set: Option<HashSet<String>> = query
        .host_ids
        .as_deref()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect::<HashSet<_>>()
        })
        .filter(|s| !s.is_empty());

    let selected: Vec<_> = all_hosts
        .into_iter()
        .filter(|h| filter_set.as_ref().is_none_or(|set| set.contains(&h.id)))
        .collect();

    let settings = crate::monitor::policy::load(&state.db, None).await?;
    let mut hosts_out = Vec::with_capacity(selected.len());
    for host in selected {
        let points = history_window(&state, &host.id, &cutoff, max_points, |s| {
            snapshot_to_fleet_point(&s)
        })
        .await?;
        let connected = state.ssh_pool.host_status(&host.id).await.connected;
        let cfg = settings.get(&host.id).cloned().unwrap_or_default();
        let collection = collection(
            &state,
            &host.id,
            &cfg,
            points.last().map(|p| p.sampled_at.as_str()),
            None,
        )
        .await;
        hosts_out.push(FleetHostHistory {
            collection,
            host_id: host.id,
            name: host.name,
            hostname: host.hostname,
            connected,
            points,
        });
    }

    Ok(Json(FleetHistoryResponse {
        range: range_label.to_string(),
        generated_at: Utc::now().to_rfc3339(),
        hosts: hosts_out,
    }))
}

#[derive(Deserialize)]
pub struct LogsQuery {
    pub tail: Option<u32>,
}

#[derive(Deserialize)]
pub struct ContainerActionRequest {
    pub action: DockerAction,
    #[serde(default)]
    pub confirm: bool,
}

#[derive(Serialize)]
pub struct ContainerActionResponse {
    pub ok: bool,
    pub container_id: String,
    pub action: DockerAction,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Deserialize)]
pub struct FleetQuery {
    /// Optional comma-separated list of host IDs; omit to inspect all hosts.
    pub host_ids: Option<String>,
    /// When true, actively sample hosts concurrently over pooled SSH.
    #[serde(default)]
    pub refresh: bool,
    #[serde(default)]
    pub cached: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetAlert {
    pub severity: String, // "warning" | "critical"
    pub host_id: String,
    pub host_name: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetHostSummary {
    pub host_id: String,
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub tags: Vec<String>,
    pub connected: bool,
    pub snapshot: Option<HostSnapshot>,
    pub error: Option<String>,
    #[serde(flatten)]
    pub collection: CollectionStatus,
}

#[derive(Debug, Clone, Serialize)]
pub struct CollectionStatus {
    pub sampled_at: Option<String>,
    pub age_secs: Option<i64>,
    pub stale_after_secs: u64,
    pub freshness: &'static str,
    pub collection_status: &'static str,
    pub error_reason: Option<&'static str>,
    pub collection_ms: Option<u64>,
}

fn sample_age(at: Option<&str>, ttl: u64) -> (Option<i64>, &'static str) {
    let age = at
        .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
        .map(|v| (Utc::now() - v.to_utc()).num_seconds());
    let freshness = match age {
        None => "missing",
        Some(v) if (0..=ttl as i64).contains(&v) => "fresh",
        _ => "stale",
    };
    (age, freshness)
}

async fn collection(
    st: &AppState,
    id: &str,
    settings: &crate::monitor::policy::Settings,
    at: Option<&str>,
    ms: Option<u64>,
) -> CollectionStatus {
    let ttl = settings.ttl(st.config.monitor_bg_interval_secs);
    let (age, freshness) = sample_age(at, ttl);
    // Cached data and authorization to obtain the next sample are independent.
    // A push agent never needs a vault/SSH grant, even after a restart.
    let failure = st.monitor.failure(id).await;
    let locked = settings.heartbeat.is_none()
        && match settings.grant_locked {
            Some(true) => true,
            // The scheduler validates the mounted key and pin on use. Reading
            // history must never open a grant or decrypt credentials.
            Some(false) => {
                !crate::security::unattended::configured()
                    || failure.is_some_and(|f| f.status == "vault_locked")
            }
            None => !settings.collector && !st.vault.is_unlocked().await,
        };
    let (status, error) = if settings
        .heartbeat
        .is_some_and(|seen| !(0..=ttl as i64).contains(&(Utc::now().timestamp() - seen)))
    {
        ("offline", Some("Agent 心跳超时"))
    } else if locked {
        (
            "vault_locked",
            Some(if settings.grant_locked.is_some() {
                "独立采集授权已锁定或不可用"
            } else {
                "凭据库已锁定，缺少独立采集授权"
            }),
        )
    } else if let Some(f) = failure
        && f.status != "vault_locked"
    {
        (f.status, Some(f.reason))
    } else if freshness == "fresh" {
        ("online", None)
    } else if freshness == "stale" {
        ("stale", Some("历史读数已过期"))
    } else {
        ("unknown", Some("尚未收到采样"))
    };
    CollectionStatus {
        sampled_at: at.map(str::to_string),
        age_secs: age,
        stale_after_secs: ttl,
        freshness,
        collection_status: status,
        error_reason: error,
        collection_ms: ms,
    }
}

pub(crate) async fn decorate(st: &AppState, id: &str, out: &mut Value) -> AppResult<()> {
    let cfg = crate::monitor::policy::one(&st.db, id).await?;
    add_status(st, id, out, &cfg).await
}
pub(crate) async fn decorate_fleet(st: &AppState, items: &mut [Value]) -> AppResult<()> {
    let cfgs = crate::monitor::policy::load(&st.db, None).await?;
    for item in items {
        let id = item["host_id"].as_str().unwrap_or_default().to_owned();
        if let Some(cfg) = cfgs.get(&id) {
            add_status(st, &id, item, cfg).await?;
        }
    }
    Ok(())
}
async fn add_status(
    st: &AppState,
    id: &str,
    out: &mut Value,
    cfg: &crate::monitor::policy::Settings,
) -> AppResult<()> {
    let at = out["sampled_at"].as_str();
    let info = collection(st, id, cfg, at, out["collection_ms"].as_u64()).await;
    if let Some(o) = out.as_object_mut() {
        o.extend(serde_json::from_value::<serde_json::Map<String, Value>>(
            json!(info),
        )?);
        if o.contains_key("docker_available") && o.get("docker_status").is_none_or(Value::is_null) {
            let status = crate::monitor::models::DockerStatus::from_sample(
                o.get("docker_available").and_then(Value::as_bool),
                o.get("docker_error").and_then(Value::as_str),
                o.get("containers_total")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize),
            );
            o.insert("docker_status".into(), json!(status));
        }
        if o.contains_key("docker_available")
            && o.get("docker_available") != Some(&Value::Bool(true))
        {
            for k in ["containers_running", "containers_total"] {
                if let Some(v) = o.get_mut(k) {
                    *v = Value::Null;
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetSummaryResponse {
    pub sampled_at: String,
    pub total_hosts: usize,
    pub stale_after_secs: u64,
    pub online_hosts: usize,
    pub avg_cpu_percent: Option<f64>,
    pub max_cpu_percent: Option<f64>,
    pub total_mem_kb: u64,
    pub used_mem_kb: u64,
    pub mem_used_percent: f64,
    pub max_disk_percent: f64,
    pub containers_running: usize,
    pub containers_total: usize,
    pub alerts: Vec<FleetAlert>,
    pub hosts: Vec<FleetHostSummary>,
}

pub(crate) fn fresh(at: &str, ttl: u64) -> bool {
    chrono::DateTime::parse_from_rfc3339(at)
        .is_ok_and(|date| (0..=ttl as i64).contains(&(Utc::now() - date.to_utc()).num_seconds()))
}

// Read only the latest row for missing hosts, in one database visit. No SSH,
// credential decryption, or per-host blocking tasks on the cold start path.
async fn last_samples(
    st: &AppState,
    ids: Vec<String>,
) -> AppResult<std::collections::HashMap<String, HostSnapshot>> {
    let mut samples = std::collections::HashMap::new();
    let mut missing = Vec::new();
    for id in ids {
        if let Some(snapshot) = st.monitor.latest_snapshot(&id).await {
            samples.insert(id, snapshot);
        } else {
            missing.push(id);
        }
    }
    if missing.is_empty() {
        return Ok(samples);
    }
    let payloads=st.db.with_conn(move|c|{
        let mut rows=vec![];
        let mut stmt=c.prepare_cached("SELECT payload_json FROM host_metrics WHERE host_id=? ORDER BY sampled_at DESC LIMIT 1")?;
        for id in missing {
            use rusqlite::OptionalExtension;
            if let Some(raw)=stmt.query_row([&id],|r|r.get::<_,String>(0)).optional()? {rows.push((id,raw));}
        }
        Ok(rows)
    }).await?;
    for (id, raw) in payloads {
        if let Ok(s) = serde_json::from_str::<HostSnapshot>(&raw)
            && s.host_id == id
        {
            samples.insert(id, s.normalize_cached());
        }
    }
    Ok(samples)
}

pub async fn fleet_summary(
    State(state): State<AppState>,
    auth: AuthSession,
    Query(query): Query<FleetQuery>,
) -> AppResult<Json<FleetSummaryResponse>> {
    auth.identity.admin()?;
    let allow_ssh = auth.identity.unlocked(&state).await;
    if !allow_ssh && query.refresh && !query.cached {
        return Err(AppError::VaultLocked);
    }
    let all_hosts = state.db.list_hosts().await?;
    let filter_set: Option<HashSet<String>> = query
        .host_ids
        .as_deref()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect::<HashSet<_>>()
        })
        .filter(|s| !s.is_empty());

    let selected: Vec<_> = all_hosts
        .into_iter()
        .filter(|h| filter_set.as_ref().is_none_or(|set| set.contains(&h.id)))
        .collect();

    let policy = super::ops::policy(&state.db).await?;
    let stale_after_secs = state.config.monitor_bg_interval_secs * 3;
    let cfgs = crate::monitor::policy::load(&state.db, None).await?;
    let refresh_slots = std::sync::Arc::new(tokio::sync::Semaphore::new(6));
    let mut saved = last_samples(&state, selected.iter().map(|h| h.id.clone()).collect()).await?;
    let mut join_set = JoinSet::new();
    for (idx, host) in selected.into_iter().enumerate() {
        let st = state.clone();
        let cached = saved.remove(&host.id);
        let cfg = cfgs.get(&host.id).cloned().unwrap_or_default();
        let stale_after_secs = cfg.ttl(state.config.monitor_bg_interval_secs);
        let refresh_slots = refresh_slots.clone();
        let force_refresh = allow_ssh
            && !query.cached
            && cfg.heartbeat.is_none()
            && (query.refresh
                || cached
                    .as_ref()
                    .is_none_or(|s| !fresh(&s.sampled_at, stale_after_secs)));
        join_set.spawn(async move {
            let mut err_msg: Option<String> = None;
            let snap = if force_refresh {
                match timeout(Duration::from_secs(7), async {
                    let _permit = refresh_slots
                        .acquire()
                        .await
                        .map_err(|_| AppError::Internal("Monitor closed".into()))?;
                    st.monitor.background(&host.id, &st).await
                })
                .await
                {
                    Ok(Ok(s)) => Some(s),
                    Ok(Err(_)) => {
                        err_msg = Some("采集失败".into());
                        cached
                    }
                    Err(_) => {
                        err_msg = Some("SSH monitoring sample timed out (7s)".to_string());
                        cached
                    }
                }
            } else {
                cached
            };

            let connected = st.ssh_pool.host_status(&host.id).await.connected;
            let mut status = collection(
                &st,
                &host.id,
                &cfg,
                snap.as_ref().map(|s| s.sampled_at.as_str()),
                snap.as_ref().and_then(|s| s.collection_ms),
            )
            .await;
            if err_msg.is_some()
                && !matches!(
                    status.collection_status,
                    "ssh_unreachable" | "vault_locked" | "collection_failed"
                )
            {
                status.collection_status = "collection_failed";
                status.error_reason = Some("采样等待超时");
            }
            if matches!(
                status.collection_status,
                "offline" | "ssh_unreachable" | "collection_failed" | "vault_locked"
            ) {
                err_msg = status.error_reason.map(str::to_owned);
            }
            (
                idx,
                FleetHostSummary {
                    host_id: host.id,
                    name: host.name,
                    hostname: host.hostname,
                    port: host.port,
                    tags: host.tags,
                    connected,
                    snapshot: snap,
                    error: err_msg,
                    collection: status,
                },
            )
        });
    }

    let mut ordered: Vec<(usize, FleetHostSummary)> = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(item) = res {
            ordered.push(item);
        }
    }
    ordered.sort_by_key(|(idx, _)| *idx);
    let hosts: Vec<FleetHostSummary> = ordered.into_iter().map(|(_, h)| h).collect();

    let mut online_hosts = 0usize;
    let mut cpu_sum = 0.0f64;
    let mut cpu_count = 0usize;
    let mut max_cpu: Option<f64> = None;
    let mut total_mem_kb = 0u64;
    let mut used_mem_kb = 0u64;
    let mut max_disk_percent = 0.0f64;
    let mut containers_running = 0usize;
    let mut containers_total = 0usize;
    let mut alerts = Vec::new();

    for h in &hosts {
        let policy = cfgs
            .get(&h.host_id)
            .cloned()
            .unwrap_or_default()
            .policy(&policy);
        if let Some(err) = h.error.as_deref()
            && policy.mute_until <= Utc::now().timestamp()
            && h.collection.collection_status != "vault_locked"
        {
            alerts.push(FleetAlert {
                severity: "critical".to_string(),
                host_id: h.host_id.clone(),
                host_name: h.name.clone(),
                message: format!("Unreachable: {err}"),
            });
        }
        if let Some(snap) = h.snapshot.as_ref()
            && h.error.is_none()
            && h.collection.collection_status == "online"
        {
            online_hosts += 1;
            if let Some(cpu) = snap.cpu_percent {
                cpu_sum += cpu;
                cpu_count += 1;
                max_cpu = Some(max_cpu.map_or(cpu, |m| m.max(cpu)));
            }
            total_mem_kb = total_mem_kb.saturating_add(snap.mem_total_kb);
            used_mem_kb = used_mem_kb.saturating_add(snap.mem_used_kb);
            max_disk_percent = max_disk_percent.max(snap.disk_max_percent());
            containers_total += snap.containers.len();
            containers_running += snap.container_running_count();
            if policy.mute_until > Utc::now().timestamp() {
                continue;
            }
            for alert in crate::monitor::alerts::thresholds(snap, &policy) {
                alerts.push(FleetAlert {
                    severity: alert.severity.to_string(),
                    host_id: h.host_id.clone(),
                    host_name: h.name.clone(),
                    message: alert.message,
                });
            }
        }
    }

    let mem_used_percent = if total_mem_kb > 0 {
        ((used_mem_kb as f64 / total_mem_kb as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };
    let avg_cpu_percent = if cpu_count > 0 {
        Some(((cpu_sum / cpu_count as f64) * 10.0).round() / 10.0)
    } else {
        None
    };

    Ok(Json(FleetSummaryResponse {
        stale_after_secs,
        sampled_at: Utc::now().to_rfc3339(),
        total_hosts: hosts.len(),
        online_hosts,
        avg_cpu_percent,
        max_cpu_percent: max_cpu.map(|v| (v * 10.0).round() / 10.0),
        total_mem_kb,
        used_mem_kb,
        mem_used_percent,
        max_disk_percent: (max_disk_percent * 10.0).round() / 10.0,
        containers_running,
        containers_total,
        alerts,
        hosts,
    }))
}

pub async fn latest_metrics(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.identity.admin()?;
    let cfg = crate::monitor::policy::one(&state.db, &id).await?;
    let cached = last_samples(&state, vec![id.clone()]).await?.remove(&id);
    let needs_refresh = cached.as_ref().is_none_or(|s| {
        !fresh(
            &s.sampled_at,
            cfg.ttl(state.config.monitor_bg_interval_secs),
        )
    });
    let snap = if needs_refresh && auth.identity.unlocked(&state).await && cfg.heartbeat.is_none() {
        match state.monitor.background(&id, &state).await {
            Ok(s) => s,
            Err(err) => cached.ok_or(err)?,
        }
    } else {
        cached.ok_or_else(|| AppError::NotFound("No monitoring sample available".into()))?
    };
    let mut out = json!(snap);
    add_status(&state, &id, &mut out, &cfg).await?;
    Ok(Json(out))
}

pub async fn metrics_history(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(host_id): Path<String>,
    Query(query): Query<HistoryQuery>,
) -> AppResult<Json<Vec<HostSnapshot>>> {
    auth.identity.admin()?;
    let _ = state
        .db
        .get_host(host_id.clone())
        .await?
        .ok_or_else(|| AppError::NotFound(format!("Host '{host_id}' not found")))?;
    let limit = query.limit.unwrap_or(120).clamp(1, 500);
    if let Some(range) = query.range.as_deref() {
        let (_, mins) = parse_range_minutes(range)?;
        let cutoff = (Utc::now() - chrono::Duration::minutes(mins)).to_rfc3339();
        return Ok(Json(
            history_window(&state, &host_id, &cutoff, limit, |s| s).await?,
        ));
    }
    let history = state.monitor.history(&state.db, &host_id, limit).await?;
    Ok(Json(history))
}

pub async fn ws_monitor(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(host_id): Path<String>,
) -> Response {
    ws.on_upgrade(move |socket| async move {
 tokio::select!{ _=_auth.expired(&state)=>(), _=handle_monitor_socket(socket,state.clone(),host_id)=>() }
})
}

async fn handle_monitor_socket(mut socket: WebSocket, state: AppState, host_id: String) {
    // Verify host exists.
    match state.db.get_host(host_id.clone()).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            let err = json!({
                "type": "error",
                "host_id": host_id,
                "code": "NOT_FOUND",
                "error": "Host not found",
            });
            let _ = socket.send(Message::Text(err.to_string().into())).await;
            let _ = socket.close().await;
            return;
        }
        Err(e) => {
            let err = json!({
                "type": "error",
                "host_id": host_id,
                "code": e.code(),
                "error": e.to_string(),
            });
            let _ = socket.send(Message::Text(err.to_string().into())).await;
            let _ = socket.close().await;
            return;
        }
    }

    // Send recent persisted history right away so charts render immediately.
    if let Ok(history) = state.monitor.history(&state.db, &host_id, 60).await {
        let cfg = crate::monitor::policy::one(&state.db, &host_id)
            .await
            .unwrap_or_default();
        let interval = if cfg.heartbeat.is_some() {
            cfg.interval(state.config.monitor_bg_interval_secs)
        } else {
            state.config.monitor_ws_interval_secs
        };
        let msg = json!({
            "type": "history",
            "host_id": host_id,
            "interval_secs": interval,
            "stale_after_secs":cfg.ttl(state.config.monitor_bg_interval_secs),
            "samples": history,
        });
        if socket
            .send(Message::Text(msg.to_string().into()))
            .await
            .is_err()
        {
            return;
        }
    }

    let mut sub = state
        .monitor
        .subscribe_fast(host_id.clone(), state.clone())
        .await;
    let (mut ws_tx, mut ws_rx) = socket.split();

    loop {
        tokio::select! {
            evt = sub.rx.recv() => {
                match evt {
                    Ok(event) => {
                        if let Ok(text) = serde_json::to_string(&event)
                            && ws_tx.send(Message::Text(text.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                }
            }
            ws_msg = ws_rx.next() => {
                match ws_msg {
                    Some(Ok(Message::Text(txt))) => {
                        if txt.contains("ping") {
                            let _ = ws_tx.send(Message::Text(r#"{"type":"pong"}"#.into())).await;
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        let _ = ws_tx.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                }
            }
        }
    }

    let _ = ws_tx.close().await;
}

pub async fn docker_inspect(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path((host_id, container_id)): Path<(String, String)>,
) -> AppResult<Json<Value>> {
    let ssh = state
        .ssh_pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await?;
    let inspected = inspect_container(&ssh, &container_id).await?;
    Ok(Json(inspected))
}

pub async fn docker_action(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path((host_id, container_id)): Path<(String, String)>,
    Json(req): Json<ContainerActionRequest>,
) -> AppResult<Json<ContainerActionResponse>> {
    if !req.confirm {
        return Err(AppError::BadRequest(
            "Explicit user confirmation (confirm: true) is required for container lifecycle actions"
                .to_string(),
        ));
    }

    crate::monitor::docker::validate_container_id(&container_id)?;
    let pool = crate::ssh::SshPool::new();
    let ssh = pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await?;
    let job = super::ops::start(
        &state,
        format!("docker.{}", req.action.as_str()),
        format!("{host_id} · {container_id}"),
        _auth.session.identity.username,
    )
    .await?;
    tokio::spawn(async move {
        let result = run_container_action(&ssh, &container_id, req.action).await;
        pool.disconnect_all().await;
        super::ops::finish(
            &state,
            job,
            result.is_ok(),
            result
                .as_ref()
                .err()
                .map(|e| e.code().to_string())
                .unwrap_or_default(),
        )
        .await?;
        let exec = result?;
        let host_name = state
            .db
            .get_host(host_id.clone())
            .await
            .ok()
            .flatten()
            .map(|h| h.name);
        let _ = state
            .db
            .insert_audit_log(crate::db::models::NewAuditLog {
                category: "docker_action".to_string(),
                host_id: Some(host_id.clone()),
                host_name,
                action: format!("docker_{}", req.action.as_str()),
                summary: format!(
                    "Confirmed docker {} on container {}",
                    req.action.as_str(),
                    container_id
                ),
                status: "ok".to_string(),
                details_json: json!({ "container_id": container_id, "action": req.action })
                    .to_string(),
            })
            .await;

        // Trigger a quick fresh snapshot so monitor views reflect the updated container state immediately.
        let st = state.clone();
        let hid = host_id.clone();
        tokio::spawn(async move {
            let _ = st
                .monitor
                .sample_host(&hid, &st.db, &st.vault, &st.ssh_pool, false)
                .await;
        });

        Ok(Json(ContainerActionResponse {
            ok: true,
            container_id,
            action: req.action,
            stdout: exec.stdout.trim().to_string(),
            stderr: exec.stderr.trim().to_string(),
        }))
    })
    .await
    .map_err(|_| AppError::Internal("Container action worker stopped".into()))?
}

pub async fn ws_docker_logs(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path((host_id, container_id)): Path<(String, String)>,
    Query(query): Query<LogsQuery>,
) -> Response {
    let tail = query.tail.unwrap_or(200).clamp(10, 2000);
    ws.on_upgrade(move |socket| async move {
 tokio::select!{ _=_auth.expired(&state)=>(), _=handle_docker_logs_socket(socket,state.clone(),host_id,container_id,tail)=>() }
})
}

/// Decode and redact each SSH stream independently. A frame may split a
/// character, an escape sequence, or a password in the middle of a line.
#[derive(Default)]
struct LogStream {
    decoder: crate::ssh::PlainStream,
    line: String,
    discard: bool,
    pem: bool,
}
impl LogStream {
    fn push(&mut self, bytes: &[u8]) -> String {
        let decoded = self.decoder.push(bytes);
        let mut out = String::new();
        for piece in decoded.split_inclusive('\n') {
            if self.line.len() + piece.len() > 65536 {
                self.line.clear();
                self.discard = true;
            }
            if !self.discard {
                self.line.push_str(piece);
            }
            if piece.ends_with('\n') {
                out.push_str(&self.flush());
            }
        }
        out
    }
    fn flush(&mut self) -> String {
        let line = std::mem::take(&mut self.line);
        if std::mem::take(&mut self.discard) {
            return "[TRUNCATED LOG LINE]\n".into();
        }
        if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
            self.pem = true;
        }
        if self.pem {
            if line.contains("-----END ") && line.contains("PRIVATE KEY-----") {
                self.pem = false;
            }
            return "[REDACTED_PRIVATE_KEY]\n".into();
        }
        crate::ai::redactor::redact_sensitive(&line)
    }
    fn finish(&mut self) -> String {
        self.line.push_str(&self.decoder.finish());
        self.flush()
    }
}

#[test]
fn split_logs_preserve_text_and_remove_secrets() {
    let mut stream = LogStream::default();
    let mut text = String::new();
    for b in "中文😿\x1b[32m ok\x1b[0m\nPASSWORD=must_be_hidden\n".bytes() {
        text += &stream.push(&[b]);
    }
    assert!(text.contains("中文😿 ok\n"));
    assert!(!text.contains("must_be_hidden"));
    assert!(stream.push(&[b'x'; 70000]).is_empty());
    assert_eq!(stream.finish(), "[TRUNCATED LOG LINE]\n");
}

async fn handle_docker_logs_socket(
    mut socket: WebSocket,
    state: AppState,
    host_id: String,
    container_id: String,
    tail: u32,
) {
    let ssh = match state
        .ssh_pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await
    {
        Ok(s) => s,
        Err(err) => {
            let msg = json!({
                "type": "error",
                "code": err.code(),
                "error": err.to_string(),
                "details": err.details(),
            });
            let _ = socket.send(Message::Text(msg.to_string().into())).await;
            let _ = socket.close().await;
            return;
        }
    };

    let (channel, _lease) = match open_container_logs_stream(&ssh, &container_id, tail).await {
        Ok(pair) => pair,
        Err(err) => {
            let msg = json!({
                "type": "error",
                "code": err.code(),
                "error": err.to_string(),
            });
            let _ = socket.send(Message::Text(msg.to_string().into())).await;
            let _ = socket.close().await;
            return;
        }
    };

    let ready = json!({
        "type": "ready",
        "host_id": host_id,
        "container_id": container_id,
        "tail": tail,
    });
    if socket
        .send(Message::Text(ready.to_string().into()))
        .await
        .is_err()
    {
        let _ = channel.close().await;
        return;
    }

    let mut stdout = LogStream::default();
    let mut stderr = LogStream::default();
    let (mut ch_read, ch_write) = channel.split();
    let (mut ws_tx, mut ws_rx) = socket.split();

    loop {
        tokio::select! {
            ssh_msg = ch_read.wait() => {
                match ssh_msg {
                    Some(ChannelMsg::Data { data }) => {
                        let data=stdout.push(&data);
                        if data.is_empty() {continue}
                        let chunk=json!({"type":"log","stream":"stdout","data":data});
                        if ws_tx.send(Message::Text(chunk.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        let data=stderr.push(&data);
                        if data.is_empty() {continue}
                        let chunk=json!({"type":"log","stream":"stderr","data":data});
                        if ws_tx.send(Message::Text(chunk.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                        for (stream,tail) in [("stdout",stdout.finish()),("stderr",stderr.finish())] {
                            if !tail.is_empty() {
                                let chunk=json!({"type":"log","stream":stream,"data":tail});
                                let _=ws_tx.send(Message::Text(chunk.to_string().into())).await;
                            }
                        }
                        let _ = ws_tx
                            .send(Message::Text(r#"{"type":"end"}"#.into()))
                            .await;
                        break;
                    }
                    _ => {}
                }
            }
            ws_msg = ws_rx.next() => {
                match ws_msg {
                    Some(Ok(Message::Ping(p))) => {
                        let _ = ws_tx.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                }
            }
        }
    }

    let _ = ch_write.eof().await;
    let _ = ch_write.close().await;
    let _ = ws_tx.close().await;
}

#[cfg(test)]
mod archive_tests {
    use super::*;
    use crate::{
        config::Config,
        db::Database,
        monitor::{ContainerInfo, ListeningPort, collector::parse_sample_output},
    };
    use std::time::Instant;

    #[test]
    fn range_is_explicit_and_capped_at_thirty_days() {
        for days in [7, 14, 30] {
            let label = format!("{days}d");
            assert_eq!(
                parse_range_minutes(&label).unwrap(),
                (label.as_str(), days * 1440)
            );
        }
        assert!(parse_range_minutes("31d").is_err());
    }

    #[tokio::test]
    async fn archive_survives_raw_pruning_and_preserves_small_containers() -> AppResult<()> {
        let db = Database::open_in_memory()?;
        let state = AppState::new(Config::from_env(), db.clone());
        let base = Utc::now().timestamp() / 1800 * 1800;
        let at = |seconds| {
            chrono::DateTime::from_timestamp(seconds, 0)
                .unwrap()
                .to_rfc3339()
        };
        let stamp = at(base - 29 * 86400);
        let expected = stamp.clone();
        db.with_conn(move |c| {
            c.execute_batch("INSERT INTO hosts(id,name,hostname,username,auth_type,created_at,updated_at)
                VALUES('a','a','a','ops','password','0','0'),('b','b','b','ops','password','0','0')")?;
            for id in ["a","b"] {
                for t in [at(base-31*86400),stamp.clone(),at(base-29*86400+10)] {
                    let (mut s,_)=parse_sample_output(id,"",None,t.clone(),Instant::now());
                    s.docker_available=true;
                    s.ports.push(ListeningPort{proto:"tcp".into(),local_addr:"localhost".into(),process:"private".into()});
                    s.containers.push(ContainerInfo{
                        id:"same".into(),short_id:"same".into(),name:"sidecar".into(),image:"private".into(),
                        created_at:t.clone(),ports:"private".into(),state:"running".into(),status:"Up".into(),
                        cpu_percent:Some("0.03%".into()),mem_usage:Some(if id=="a" {"128KiB / 1GiB"} else {"32B / 1GiB"}.into()),
                        mem_percent:None,net_io:None,block_io:None,pids:None
                    });
                    c.execute("INSERT INTO host_metrics(host_id,sampled_at,payload_json) VALUES(?,?,?)",
                        rusqlite::params![id,t,serde_json::to_string(&s)?])?;
                }
            }
            let (rows,public):(i64,bool)=c.query_row("SELECT count(*),max(payload_json LIKE '%private%') FROM metric_archive",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
            assert_eq!((rows,public),(2,false));
            // Simulate records crossing the 30-day retention boundary.
            c.execute("INSERT INTO metric_archive VALUES('a',unixepoch()-2800000,datetime('now','-31 days'),'{}')",[])?;
            Ok(())
        }).await?;
        let start = at(base - 30 * 86400);
        let raw = history_window(&state, "a", &start, 120, |s| s).await?;
        assert_eq!(raw.len(), 2);
        assert_eq!(raw[0].ports[0].process, "private");
        db.prune_old_metrics(at(base - 86400), 4320).await?;
        for (id, memory) in [("a", 0.125), ("b", 32. / 1048576.)] {
            let points =
                history_window(&state, id, &start, 120, |s| snapshot_to_fleet_point(&s)).await?;
            assert_eq!(points.len(), 1);
            assert_eq!(points[0].sampled_at, expected);
            assert_eq!(points[0].containers[0].mem_mib, Some(memory));
            assert_eq!(points[0].containers[0].cpu_percent, Some(0.03));
        }
        assert!(
            history_window(&state, "a", &at(base - 14 * 86400), 120, |s| s)
                .await?
                .is_empty()
        );
        db.with_conn(|c| {
            c.execute("DELETE FROM hosts WHERE id='b'", [])?;
            let remaining: String = c.query_row(
                "SELECT group_concat(host_id) FROM metric_archive",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(remaining, "a");
            Ok(())
        })
        .await
    }
}

#[derive(Default, Deserialize)]
pub struct SummaryQuery {
    range: Option<String>,
    from: Option<String>,
    to: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
}
pub async fn metrics_summary(
    State(st): State<AppState>,
    auth: AuthSession,
    Path(id): Path<String>,
    Query(q): Query<SummaryQuery>,
) -> AppResult<Json<Value>> {
    auth.identity.admin()?;
    crate::monitor::policy::one(&st.db, &id).await?;
    Ok(Json(q.page(&st, &id).await?))
}
pub(crate) async fn client_history(st: &AppState, id: &str, args: &Value) -> AppResult<Value> {
    let q: SummaryQuery = serde_json::from_value(args.clone())
        .map_err(|_| AppError::BadRequest("Invalid history query".into()))?;
    q.page(st, id).await
}
impl SummaryQuery {
    async fn page(self, st: &AppState, id: &str) -> AppResult<Value> {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let invalid = || {
            AppError::BadRequest(
                "Use a 1–500 limit and a supported range or RFC3339 from/to within 30 days".into(),
            )
        };
        let parse = |s: &str| {
            chrono::DateTime::parse_from_rfc3339(s)
                .map(|d| d.to_utc())
                .map_err(|_| invalid())
        };
        let limit = self.limit.unwrap_or(120);
        if !(1..=500).contains(&limit)
            || self.from.is_some() != self.to.is_some()
            || (self.range.is_some() && self.from.is_some())
        {
            return Err(invalid());
        }
        let now = Utc::now();
        let minutes = parse_range_minutes(self.range.as_deref().unwrap_or("30d"))?.1;
        let (start, end, before, row) = if let Some(token) = self.cursor {
            if token.len() > 512 {
                return Err(invalid());
            }
            let (target, start, end, at, row): (String, String, String, String, i64) =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?)
                    .map_err(|_| invalid())?;
            if target != id {
                return Err(invalid());
            }
            let (a, b) = (parse(&start)?, parse(&end)?);
            if self.range.is_some() && b - a != chrono::Duration::minutes(minutes) {
                return Err(invalid());
            }
            if let (Some(x), Some(y)) = (self.from, self.to)
                && (a != parse(&x)? || b != parse(&y)?)
            {
                return Err(invalid());
            }
            (a, b, parse(&at)?, row)
        } else {
            let end = self.to.as_deref().map(parse).transpose()?.unwrap_or(now);
            let start = self
                .from
                .as_deref()
                .map(parse)
                .transpose()?
                .unwrap_or(end - chrono::Duration::minutes(minutes));
            (start, end, end, i64::MAX)
        };
        if start >= end
            || end > now
            || end - start > chrono::Duration::days(30)
            || start < now - chrono::Duration::days(30) - chrono::Duration::minutes(15)
            || before < start
            || before > end
        {
            return Err(invalid());
        }
        let mut page = st
            .db
            .metric_page(
                id.into(),
                start.to_rfc3339(),
                end.to_rfc3339(),
                before.to_rfc3339(),
                row,
                limit,
            )
            .await?;
        // The cursor describes historical items, not the host heartbeat. A page
        // from last week (or a range without rows) must not mark a live host stale.
        let cfg = crate::monitor::policy::one(&st.db, id).await?;
        let page_at = page["items"][0]["sampled_at"].clone();
        let (age, freshness) = sample_age(
            page_at.as_str(),
            cfg.ttl(st.config.monitor_bg_interval_secs),
        );
        page["page_sampled_at"] = page_at;
        page["page_age_secs"] = json!(age);
        page["page_freshness"] = json!(freshness);
        if let Some(at) = st.monitor.latest_stamp(id).await
            && page["sampled_at"].as_str().is_none_or(|s| at.as_str() > s)
        {
            page["sampled_at"] = json!(at);
        }
        add_status(st, id, &mut page, &cfg).await?;
        Ok(page)
    }
}
