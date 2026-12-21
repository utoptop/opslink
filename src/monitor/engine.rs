use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::Serialize;
use tokio::sync::{Mutex, RwLock, Semaphore, broadcast};

use crate::db::Database;
use crate::db::models::HostMetricInsert;
use crate::error::{AppError, AppResult};
use crate::monitor::collector::{MONITOR_SAMPLE_SCRIPT, PrevSampleState, parse_sample_output};
use crate::monitor::models::HostSnapshot;
use crate::security::vault::VaultManager;
use crate::ssh::SshPool;
use crate::state::AppState;

const SAMPLE_EXEC_TIMEOUT: Duration = Duration::from_secs(10);
const SAMPLE_MAX_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MonitorEvent {
    Snapshot {
        data: Box<HostSnapshot>,
    },
    Error {
        host_id: String,
        code: String,
        error: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        details: Option<serde_json::Value>,
    },
}

struct FastStreamEntry {
    tx: broadcast::Sender<MonitorEvent>,
    subscribers: Arc<AtomicUsize>,
    poller_active: Arc<AtomicUsize>,
}

pub struct FastSubscription {
    pub rx: broadcast::Receiver<MonitorEvent>,
    subscribers: Arc<AtomicUsize>,
}

impl Drop for FastSubscription {
    fn drop(&mut self) {
        self.subscribers.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct CollectionFailure {
    pub status: &'static str,
    pub reason: &'static str,
    pub count: u8,
    at: Instant,
}

#[derive(Default)]
pub struct MonitorEngine {
    pub(super) collectors: SshPool,
    failures: RwLock<HashMap<String, CollectionFailure>>,
    prev_states: RwLock<HashMap<String, PrevSampleState>>,
    latest_snapshots: RwLock<HashMap<String, HostSnapshot>>,
    host_semaphores: Mutex<HashMap<String, Arc<Semaphore>>>,
    fast_streams: Mutex<HashMap<String, FastStreamEntry>>,
}

impl MonitorEngine {
    pub fn new() -> Self {
        Self {
            collectors: SshPool::strict(),
            ..Self::default()
        }
    }

    async fn host_semaphore(&self, host_id: &str) -> Arc<Semaphore> {
        let mut map = self.host_semaphores.lock().await;
        map.entry(host_id.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(1)))
            .clone()
    }

    pub(crate) async fn failure(&self, id: &str) -> Option<CollectionFailure> {
        self.failures.read().await.get(id).copied()
    }
    async fn fail(
        &self,
        id: &str,
        status: &'static str,
        reason: &'static str,
        db: &Database,
        persist: bool,
    ) -> AppResult<()> {
        self.prev_states.write().await.remove(id);
        let count = self
            .failure(id)
            .await
            .filter(|f| f.status == status)
            .map_or(1, |f| f.count.saturating_add(1));
        self.failures.write().await.insert(
            id.into(),
            CollectionFailure {
                status,
                reason,
                count,
                at: Instant::now(),
            },
        );
        if persist && status != "vault_locked" {
            super::alerts::record_state(db, id, None, reason).await?;
        }
        Ok(())
    }

    pub async fn latest_snapshot(&self, host_id: &str) -> Option<HostSnapshot> {
        self.latest_snapshots.read().await.get(host_id).cloned()
    }

    /// Project only cheap scalar fields under the read lock. Never clone
    /// container, mount or port arrays for the first model request.
    pub async fn agent_summary(&self, id: &str, name: &str, interval: u64) -> Option<String> {
        if self.failure(id).await.is_some() {
            return None;
        }
        let snapshots = self.latest_snapshots.read().await;
        let s = snapshots.get(id)?;
        let age = (Utc::now()
            - chrono::DateTime::parse_from_rfc3339(&s.sampled_at)
                .ok()?
                .to_utc())
        .num_seconds();
        if !(0..=(interval * 3) as i64).contains(&age) {
            return None;
        }
        let rounded = |v: f64| (v * 10.).round() / 10.;
        Some(serde_json::json!({
            "host":crate::ai::redactor::redact_sensitive(name),"at":s.sampled_at,
            "cpu_pct":s.cpu_percent.map(rounded),"ram_pct":rounded(s.mem_used_percent),
            "max_disk_pct":(!s.disks.is_empty()).then(||rounded(s.disk_max_percent())),
            "load1":s.load1.map(rounded),"docker_status":s.docker_status,"containers":s.docker_available.then_some(s.containers.len())
        }).to_string())
    }

    pub async fn fresh_snapshot(&self, id: &str, interval: u64) -> Option<HostSnapshot> {
        self.latest_snapshot(id).await.filter(|s| {
            chrono::DateTime::parse_from_rfc3339(&s.sampled_at).is_ok_and(|dt| {
                (0..=(interval * 3) as i64).contains(&(Utc::now() - dt.to_utc()).num_seconds())
            })
        })
    }

    pub async fn has_fast_subscribers(&self, host_id: &str) -> bool {
        let map = self.fast_streams.lock().await;
        map.get(host_id)
            // A lock can stop the poller while an old WebSocket is still open.
            // An idle subscription must not disable the background scheduler.
            .map(|e| {
                e.subscribers.load(Ordering::SeqCst) > 0
                    && e.poller_active.load(Ordering::SeqCst) > 0
            })
            .unwrap_or(false)
    }

    pub async fn has_prev_baseline(&self, host_id: &str) -> bool {
        self.prev_states.read().await.contains_key(host_id)
    }

    pub async fn disconnect(&self, id: &str) {
        self.collectors.disconnect(id).await;
    }

    /// Runs one merged read-only metric sample over the host's pooled SSH connection.
    pub async fn sample_host(
        &self,
        host_id: &str,
        db: &Database,
        vault: &VaultManager,
        ssh_pool: &SshPool,
        persist: bool,
    ) -> AppResult<HostSnapshot> {
        self.sample(host_id, db, vault, ssh_pool, persist, None)
            .await
    }
    pub async fn background(&self, host_id: &str, state: &AppState) -> AppResult<HostSnapshot> {
        self.sample(
            host_id,
            &state.db,
            &state.vault,
            &self.collectors,
            true,
            Some(state),
        )
        .await
    }
    async fn sample(
        &self,
        host_id: &str,
        db: &Database,
        vault: &VaultManager,
        ssh_pool: &SshPool,
        persist: bool,
        background: Option<&AppState>,
    ) -> AppResult<HostSnapshot> {
        let sem = self.host_semaphore(host_id).await;
        let _permit = sem
            .acquire_owned()
            .await
            .map_err(|_| AppError::Internal("monitor semaphore closed".to_string()))?;

        let started = Instant::now();
        let settings = super::policy::one(db, host_id).await?;
        if let Some(seen) = settings.heartbeat {
            let interval = settings.ttl(20) / 3;
            if let Some(snapshot) = self.fresh_snapshot(host_id, interval).await {
                return Ok(snapshot);
            }
            // Never treat an empty in-memory cache on controller restart as
            // a missed heartbeat, nor silently fall back to SSH.
            if (0..=(interval * 3) as i64).contains(&(Utc::now().timestamp() - seen))
                && let Some(s) = self.history(db, host_id, 1).await?.pop()
                && s.host_id == host_id
                && crate::api::monitor::fresh(&s.sampled_at, interval * 3)
            {
                return Ok(s);
            }
            self.fail(host_id, "offline", "Agent 心跳超时", db, persist)
                .await?;
            return Err(AppError::Upstream("Agent heartbeat missing".into()));
        }
        let result = tokio::time::timeout(Duration::from_secs(25), async {
            let session = if let Some(state) = background {
                super::service::connection(state, host_id).await?
            } else {
                ssh_pool.get_or_connect(host_id, db, vault).await?
            };
            session
                .exec_command(MONITOR_SAMPLE_SCRIPT, SAMPLE_EXEC_TIMEOUT, SAMPLE_MAX_BYTES)
                .await
        })
        .await
        .unwrap_or_else(|_| Err(AppError::Ssh("Sampling timed out".into())));
        let exec = match result {
            Ok(exec)
                if exec.exit_code.is_none_or(|c| c == 0)
                    && !exec.truncated
                    && exec.stdout.contains("===AEGIS_OS===") =>
            {
                exec
            }
            Ok(_) => {
                self.fail(
                    host_id,
                    "collection_failed",
                    "采样命令失败或输出不完整",
                    db,
                    persist,
                )
                .await?;
                return Err(AppError::Upstream("Incomplete monitor sample".into()));
            }
            Err(e) => {
                let (status, reason) = match &e {
                    AppError::VaultLocked => ("vault_locked", "凭据库已锁定，缺少独立采集授权"),
                    AppError::Conflict(_) | AppError::HostKeyMismatch(_) => {
                        ("ssh_unreachable", "SSH 主机身份变更，请核验指纹")
                    }
                    _ => ("ssh_unreachable", "SSH 连接或授权失败"),
                };
                if background.is_some() && status != "vault_locked" {
                    // Discard only the dedicated monitor channel, never a user's PTY.
                    let _ = tokio::time::timeout(
                        Duration::from_secs(1),
                        self.collectors.disconnect(host_id),
                    )
                    .await;
                }
                self.fail(host_id, status, reason, db, persist).await?;
                return Err(e);
            }
        };
        self.accept(
            db,
            host_id,
            &exec.stdout,
            persist,
            None,
            Some(started.elapsed().as_millis() as u64),
        )
        .await
    }
    pub(super) async fn ingest(
        &self,
        db: &Database,
        host_id: &str,
        raw: &str,
        collection_ms: Option<u64>,
        receipt: super::agent::Receipt,
    ) -> AppResult<HostSnapshot> {
        let _permit = self
            .host_semaphore(host_id)
            .await
            .acquire_owned()
            .await
            .map_err(|_| AppError::Internal("Closed".into()))?;
        self.accept(db, host_id, raw, true, Some(receipt), collection_ms)
            .await
    }
    async fn accept(
        &self,
        db: &Database,
        host_id: &str,
        raw: &str,
        persist: bool,
        receipt: Option<super::agent::Receipt>,
        collection_ms: Option<u64>,
    ) -> AppResult<HostSnapshot> {
        let now_rfc3339 = Utc::now().to_rfc3339();
        let now_inst = Instant::now();

        let prev = self.prev_states.read().await.get(host_id).cloned();
        let (mut snapshot, next_prev) =
            parse_sample_output(host_id, raw, prev.as_ref(), now_rfc3339, now_inst);

        snapshot.collection_ms = collection_ms;
        if !snapshot.valid_memory() {
            if receipt.is_none() {
                self.fail(
                    host_id,
                    "collection_failed",
                    "采样缺少有效的内存读数",
                    db,
                    persist,
                )
                .await?;
            }
            return Err(AppError::BadRequest("Missing host memory reading".into()));
        }
        if persist {
            self.persist_snapshot(db, &snapshot, receipt).await?;
        }
        self.prev_states
            .write()
            .await
            .insert(host_id.to_string(), next_prev);
        self.latest_snapshots
            .write()
            .await
            .insert(host_id.to_string(), snapshot.clone());

        let recovered = self.failures.write().await.remove(host_id).is_some();
        if persist || recovered {
            super::alerts::record(db, host_id, Some(&snapshot)).await?;
        }

        self.broadcast_event(
            host_id,
            MonitorEvent::Snapshot {
                data: Box::new(snapshot.clone()),
            },
        )
        .await;

        Ok(snapshot)
    }

    async fn persist_snapshot(
        &self,
        db: &Database,
        snap: &HostSnapshot,
        receipt: Option<super::agent::Receipt>,
    ) -> AppResult<()> {
        let payload_json = serde_json::to_string(snap)?;
        db.record_metric(
            HostMetricInsert {
                host_id: snap.host_id.clone(),
                sampled_at: snap.sampled_at.clone(),
                cpu_percent: snap.cpu_percent,
                load1: snap.load1.unwrap_or_default(),
                load5: snap.load5.unwrap_or_default(),
                load15: snap.load15.unwrap_or_default(),
                mem_total_kb: snap.mem_total_kb as i64,
                mem_used_kb: snap.mem_used_kb as i64,
                mem_used_percent: snap.mem_used_percent,
                swap_total_kb: snap.swap_total_kb.unwrap_or_default() as i64,
                swap_used_kb: snap.swap_used_kb.unwrap_or_default() as i64,
                net_rx_bps: snap.net_rx_bps,
                net_tx_bps: snap.net_tx_bps,
                disk_max_percent: snap.disk_max_percent(),
                container_running: snap.container_running_count() as i64,
                container_total: snap.containers.len() as i64,
                payload_json,
            },
            receipt,
        )
        .await
    }

    async fn broadcast_event(&self, host_id: &str, event: MonitorEvent) {
        let map = self.fast_streams.lock().await;
        if let Some(entry) = map.get(host_id) {
            let _ = entry.tx.send(event);
        }
    }

    pub async fn history(
        &self,
        db: &Database,
        host_id: &str,
        limit: usize,
    ) -> AppResult<Vec<HostSnapshot>> {
        let clamped = limit.clamp(1, 500);
        let payloads = db
            .list_host_metric_payloads(host_id.to_string(), clamped)
            .await?;
        let mut out = Vec::with_capacity(payloads.len());
        for raw in payloads {
            if let Ok(snap) = serde_json::from_str::<HostSnapshot>(&raw)
                && snap.host_id == host_id
            {
                out.push(snap.normalize_cached());
            }
        }
        Ok(out)
    }

    /// Subscribes a WebSocket client to high-frequency (default 2s) live monitoring for `host_id`.
    /// Automatically boosts sampling rate while >= 1 subscriber is attached and stops when all leave.
    pub async fn subscribe_fast(&self, host_id: String, state: AppState) -> FastSubscription {
        let (rx, subscribers, poller_active) = {
            let mut map = self.fast_streams.lock().await;
            let entry = map.entry(host_id.clone()).or_insert_with(|| {
                let (tx, _) = broadcast::channel(32);
                FastStreamEntry {
                    tx,
                    subscribers: Arc::new(AtomicUsize::new(0)),
                    poller_active: Arc::new(AtomicUsize::new(0)),
                }
            });
            entry.subscribers.fetch_add(1, Ordering::SeqCst);
            (
                entry.tx.subscribe(),
                entry.subscribers.clone(),
                entry.poller_active.clone(),
            )
        };

        // Spawn the 2s fast poller if none is currently running for this host.
        if poller_active
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            let sub_counter = subscribers.clone();
            let active_flag = poller_active.clone();
            tokio::spawn(async move {
                run_fast_poller(host_id, state, sub_counter, active_flag).await;
            });
        }

        FastSubscription { rx, subscribers }
    }

    pub(crate) async fn latest_stamp(&self, id: &str) -> Option<String> {
        self.latest_snapshots
            .read()
            .await
            .get(id)
            .map(|s| s.sampled_at.clone())
    }

    pub async fn clear_host_state(&self, host_id: &str) {
        self.prev_states.write().await.remove(host_id);
        self.latest_snapshots.write().await.remove(host_id);
        self.failures.write().await.remove(host_id);
    }

    /// Spawns the per-host background scheduler + rolling SQLite retention cleanup.
    pub fn spawn_background_scheduler(state: AppState) {
        let base = state.config.monitor_bg_interval_secs;
        let retention_hours = state.config.monitor_retention_hours;
        let max_rows = retention_hours * 3600 / 5 + 128; // shortest supported Agent cadence
        tokio::spawn(async move {
            let mut ticks = 0u64;
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last = HashMap::<String, Instant>::new();
            let mut cursor = 0;
            let slots = Arc::new(Semaphore::new(3));
            interval.tick().await;
            loop {
                interval.tick().await;
                ticks = ticks.wrapping_add(1);
                if ticks % 12 == 1 {
                    state.monitor.collectors.reap().await;
                }
                if ticks % 6 == 1
                    && let Err(err) = state.db.with_conn(super::install::expire).await
                {
                    tracing::warn!("Agent enrollment cleanup failed: {err}");
                }
                if ticks % 120 == 1 {
                    let cutoff =
                        (Utc::now() - chrono::Duration::hours(retention_hours)).to_rfc3339();
                    if let Err(e) = state.db.prune_old_metrics(cutoff, max_rows).await {
                        tracing::warn!("Monitor retention failed: {e}");
                    }
                    let _ = state
                        .db
                        .with_conn(|c| {
                            c.execute(
                                "DELETE FROM metric_rollups WHERE bucket<unixepoch()-2593800",
                                [],
                            )?;
                            Ok(())
                        })
                        .await;
                }
                let Ok(settings) = super::policy::load(&state.db, None).await else {
                    continue;
                };
                last.retain(|k, _| settings.contains_key(k));
                let mut hosts = settings.into_iter().collect::<Vec<_>>();
                hosts.sort_by(|a, b| a.0.cmp(&b.0));
                let n = hosts.len();
                for k in 0..n {
                    let idx = (cursor + k) % n;
                    let (id, p) = &hosts[idx];
                    if p.heartbeat.is_some_and(|seen| {
                        (0..=p.ttl(base) as i64).contains(&(Utc::now().timestamp() - seen))
                    }) {
                        continue;
                    }
                    let period = p.interval(base);
                    if last
                        .get(id)
                        .is_some_and(|at| at.elapsed().as_secs() < period)
                    {
                        continue;
                    }
                    if let Some(f) = state.monitor.failure(id).await
                        && f.status == "ssh_unreachable"
                        && f.at.elapsed().as_secs()
                            < (period.saturating_mul(1 << f.count.saturating_sub(1).min(4)))
                                .min(120)
                    {
                        continue;
                    }
                    if p.heartbeat.is_none()
                        && state.monitor.has_fast_subscribers(id).await
                        && state.vault.is_unlocked().await
                    {
                        continue;
                    }
                    if state.monitor.host_semaphore(id).await.available_permits() == 0 {
                        continue;
                    }
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        cursor = idx;
                        break;
                    };
                    last.insert(id.clone(), Instant::now());
                    let st = state.clone();
                    let id = id.clone();
                    tokio::spawn(async move {
                        let _slot = slot;
                        if let Err(err) = st.monitor.background(&id, &st).await {
                            tracing::debug!(host_id = %id, code = %err.code(), "Monitor sample unavailable");
                        }
                    });
                }
            }
        });
    }
}

async fn run_fast_poller(
    host_id: String,
    state: AppState,
    subscribers: Arc<AtomicUsize>,
    poller_active: Arc<AtomicUsize>,
) {
    let fast_interval = Duration::from_secs(state.config.monitor_ws_interval_secs);
    let mut tick: u64 = 0;

    // If no baseline exists yet, grab an immediate baseline + quick 400ms delta so CPU% and Net rates appear immediately!
    let had_baseline = state.monitor.has_prev_baseline(&host_id).await;

    loop {
        if subscribers.load(Ordering::SeqCst) == 0 || !state.vault.is_unlocked().await {
            // Publish idle before checking once more. A subscriber racing this exit
            // must either claim the poller or be picked up by this task.
            poller_active.store(0, Ordering::SeqCst);
            if subscribers.load(Ordering::SeqCst) == 0
                || !state.vault.is_unlocked().await
                || poller_active
                    .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
            {
                return;
            }
            continue;
        }

        let Ok(cfg) = super::policy::one(&state.db, &host_id).await else {
            poller_active.store(0, Ordering::SeqCst);
            return;
        };
        if cfg.heartbeat.is_some() {
            // Push ingestion broadcasts to this stream directly.
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        let persist_every = (cfg.interval(state.config.monitor_bg_interval_secs)
            / state.config.monitor_ws_interval_secs)
            .max(1);
        let should_persist = tick == 0
            || tick.is_multiple_of(persist_every)
            || state.monitor.failure(&host_id).await.is_some();
        match state
            .monitor
            .sample(
                &host_id,
                &state.db,
                &state.vault,
                &state.monitor.collectors,
                should_persist,
                Some(&state),
            )
            .await
        {
            Ok(_) => {}
            Err(err) => {
                state
                    .monitor
                    .broadcast_event(
                        &host_id,
                        MonitorEvent::Error {
                            host_id: host_id.clone(),
                            code: err.code().to_string(),
                            error: "监控采集暂不可用".to_string(),
                            details: None,
                        },
                    )
                    .await;
            }
        }

        tick += 1;

        let sleep_dur = if let Some(f) = state.monitor.failure(&host_id).await {
            Duration::from_secs((5u64 << f.count.min(4)).min(60))
        } else if !had_baseline && tick == 1 {
            Duration::from_millis(450)
        } else {
            fast_interval
        };
        tokio::time::sleep(sleep_dur).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn idle_socket_does_not_suppress_background_recovery() {
        let engine = MonitorEngine::new();
        let (tx, _) = broadcast::channel(1);
        let active = Arc::new(AtomicUsize::new(1));
        engine.fast_streams.lock().await.insert(
            "mac".into(),
            FastStreamEntry {
                tx,
                subscribers: Arc::new(AtomicUsize::new(1)),
                poller_active: active.clone(),
            },
        );
        assert!(engine.has_fast_subscribers("mac").await);
        active.store(0, Ordering::SeqCst);
        assert!(!engine.has_fast_subscribers("mac").await);
    }
}
