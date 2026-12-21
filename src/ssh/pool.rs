use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use chrono::Utc;
use russh::{Channel, ChannelMsg, Disconnect, client};
use russh_sftp::client::SftpSession;
use tokio::sync::{Mutex, RwLock};
use tokio::time::timeout;

use crate::db::Database;
use crate::db::models::HostRecord;
use crate::error::{AppError, AppResult};
use crate::security::vault::VaultManager;
use crate::ssh::client::{AegisSshHandler, connect_pinned};

const MAX_JUMP_DEPTH: usize = 5;
const IDLE_SECS: u64 = 180;

#[derive(Default)]
struct Timings {
    calls: AtomicUsize,
    errors: AtomicUsize,
    ms: AtomicUsize,
}
static CONNECT: std::sync::LazyLock<Timings> = std::sync::LazyLock::new(Default::default);
static EXEC: std::sync::LazyLock<Timings> = std::sync::LazyLock::new(Default::default);
static REUSES: AtomicUsize = AtomicUsize::new(0);
static BACKOFF: AtomicUsize = AtomicUsize::new(0);
pub fn metrics() -> serde_json::Value {
    let get = |a: &AtomicUsize| a.load(Ordering::Relaxed);
    serde_json::json!({"handshakes":get(&CONNECT.calls),"handshake_errors":get(&CONNECT.errors),"handshake_ms":get(&CONNECT.ms),
    "commands":get(&EXEC.calls),"command_errors":get(&EXEC.errors),"command_ms":get(&EXEC.ms),"reuses":get(&REUSES),"backoff":get(&BACKOFF)})
}
struct Timing<'a>(&'a Timings, Instant, bool);
impl Drop for Timing<'_> {
    fn drop(&mut self) {
        self.0.calls.fetch_add(1, Ordering::Relaxed);
        self.0
            .ms
            .fetch_add(self.1.elapsed().as_millis() as usize, Ordering::Relaxed);
        if !self.2 {
            self.0.errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// RAII lease counting an active multiplexed channel on a pooled SSH session.
pub struct ChannelLease {
    counter: Arc<AtomicUsize>,
    touched: Arc<std::sync::Mutex<Instant>>,
}

impl Drop for ChannelLease {
    fn drop(&mut self) {
        if let Ok(mut t) = self.touched.lock() {
            *t = Instant::now();
        }
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ExecOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<u32>,
    pub truncated: bool,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

struct PooledSftp {
    session: Arc<SftpSession>,
    _lease: ChannelLease,
}

pub struct ManagedSshSession {
    pub host_id: String,
    pub hostname: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint: String,
    pub connected_at: String,
    pub handle: Arc<client::Handle<AegisSshHandler>>,
    jump_parent: Option<Arc<ManagedSshSession>>,
    active_channels: Arc<AtomicUsize>,
    sftp_slot: Mutex<Option<PooledSftp>>,
    touched: Arc<std::sync::Mutex<Instant>>,
    pub(crate) stamp: String,
    invalidated: Arc<AtomicBool>,
}

impl ManagedSshSession {
    pub fn is_closed(&self) -> bool {
        if self.invalidated.load(Ordering::Acquire) || self.handle.is_closed() {
            return true;
        }
        if let Some(parent) = &self.jump_parent
            && parent.is_closed()
        {
            return true;
        }
        false
    }

    pub fn active_channels(&self) -> usize {
        self.active_channels.load(Ordering::Relaxed)
    }

    pub fn depends_on(&self, host_id: &str) -> bool {
        let mut cursor = self.jump_parent.as_deref();
        while let Some(parent) = cursor {
            if parent.host_id == host_id {
                return true;
            }
            cursor = parent.jump_parent.as_deref();
        }
        false
    }

    fn ready(&self) -> AppResult<()> {
        if self.is_closed() {
            return Err(AppError::Ssh("SSH connection closed".into()));
        }
        self.touch();
        Ok(())
    }
    fn touch(&self) {
        if let Ok(mut t) = self.touched.lock() {
            *t = Instant::now();
        }
    }
    pub fn acquire_lease(&self) -> ChannelLease {
        self.active_channels.fetch_add(1, Ordering::Relaxed);
        ChannelLease {
            counter: self.active_channels.clone(),
            touched: self.touched.clone(),
        }
    }

    /// Opens an interactive PTY shell channel multiplexed on this shared SSH connection.
    pub async fn open_pty(
        &self,
        cols: u32,
        rows: u32,
        term: &str,
    ) -> AppResult<(Channel<client::Msg>, ChannelLease)> {
        self.ready()?;
        let lease = self.acquire_lease();
        let channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| AppError::Ssh(format!("Failed to open SSH session channel: {e}")))?;

        channel
            .request_pty(false, term, cols.max(10), rows.max(4), 0, 0, &[])
            .await
            .map_err(|e| AppError::Ssh(format!("Failed to request PTY: {e}")))?;

        channel
            .request_shell(false)
            .await
            .map_err(|e| AppError::Ssh(format!("Failed to start shell: {e}")))?;

        Ok((channel, lease))
    }

    /// Opens an SFTP subsystem channel multiplexed on this shared SSH connection.
    pub async fn open_sftp_channel(&self) -> AppResult<(Channel<client::Msg>, ChannelLease)> {
        self.ready()?;
        let lease = self.acquire_lease();
        let channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| AppError::Ssh(format!("Failed to open SFTP session channel: {e}")))?;

        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| AppError::Ssh(format!("Failed to start SFTP subsystem: {e}")))?;

        Ok((channel, lease))
    }

    /// Returns a connection-level reused SFTP session, lazily initializing it over a single
    /// multiplexed SFTP subsystem channel on this SSH connection.
    pub async fn sftp_session(&self) -> AppResult<Arc<SftpSession>> {
        self.ready()?;
        let mut guard = self.sftp_slot.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.session.clone());
        }

        let (channel, lease) = self.open_sftp_channel().await?;
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| AppError::Ssh(format!("Failed to initialize SFTP subsystem: {e}")))?;
        let arc = Arc::new(sftp);
        *guard = Some(PooledSftp {
            session: arc.clone(),
            _lease: lease,
        });
        tracing::info!(
            host_id = %self.host_id,
            "Initialized connection-level reused SFTP session"
        );
        Ok(arc)
    }

    /// Drops and closes any cached SFTP session so the next call opens a fresh SFTP channel.
    pub async fn reset_sftp_session(&self) {
        let old = {
            let mut guard = self.sftp_slot.lock().await;
            guard.take()
        };
        if let Some(pooled) = old {
            let _ = pooled.session.close().await;
        }
    }

    /// Opens a long-lived streaming exec channel (e.g. `docker logs -f`) multiplexed on this SSH connection.
    pub async fn open_exec_stream(
        &self,
        command: &str,
    ) -> AppResult<(Channel<client::Msg>, ChannelLease)> {
        self.ready()?;
        let lease = self.acquire_lease();
        let channel =
            self.handle.channel_open_session().await.map_err(|e| {
                AppError::Ssh(format!("Failed to open streaming exec channel: {e}"))
            })?;

        channel
            .exec(true, command)
            .await
            .map_err(|e| AppError::Ssh(format!("Failed to start remote streaming command: {e}")))?;

        Ok((channel, lease))
    }

    /// Executes a non-interactive command multiplexed on this shared SSH connection.
    pub async fn exec_command(
        &self,
        command: &str,
        exec_timeout: Duration,
        max_bytes: usize,
    ) -> AppResult<ExecOutput> {
        let mut elapsed = Timing(&EXEC, Instant::now(), false);
        self.ready()?;
        let _lease = self.acquire_lease();
        let deadline = tokio::time::Instant::now() + exec_timeout;
        let mut channel = tokio::time::timeout_at(deadline, self.handle.channel_open_session())
            .await
            .map_err(|_| AppError::Ssh("Failed to open exec channel in time".into()))?
            .map_err(|e| AppError::Ssh(format!("Failed to open exec channel: {e}")))?;
        let run = async {
            self.ready()?;
            channel
                .exec(true, command)
                .await
                .map_err(|e| AppError::Ssh(format!("Failed to execute command: {e}")))?;
            let mut stdout = super::text::Capture::default();
            let mut stderr = super::text::Capture::default();
            let mut exit_code = None;
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => stdout.append(&data, max_bytes),
                    ChannelMsg::ExtendedData { data, ext: 1 } => stderr.append(&data, max_bytes),
                    ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
            let (stdout, stdout_bytes, stdout_truncated) = stdout.finish();
            let (stderr, stderr_bytes, stderr_truncated) = stderr.finish();
            elapsed.2 = exit_code == Some(0);
            Ok(ExecOutput {
                stdout,
                stderr,
                stdout_bytes,
                stderr_bytes,
                stdout_truncated,
                stderr_truncated,
                truncated: stdout_truncated || stderr_truncated,
                exit_code,
            })
        };
        match tokio::time::timeout_at(deadline, run).await {
            Ok(result) => result,
            Err(_) => {
                let _ = timeout(Duration::from_millis(300), channel.close()).await;
                Err(AppError::Ssh(format!(
                    "Remote command timed out after {}s",
                    exec_timeout.as_secs()
                )))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ConnectionMetrics {
    pub connected: bool,
    pub active_channels: usize,
}

#[derive(Default)]
pub struct SshPool {
    sessions: RwLock<HashMap<String, Arc<ManagedSshSession>>>,
    connect_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    failures: Mutex<HashMap<String, (Instant, u32)>>,
    strict: bool,
    invalidated: Arc<AtomicBool>,
}

impl SshPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn strict() -> Self {
        Self {
            strict: true,
            ..Self::default()
        }
    }
    pub(crate) async fn invalidate(&self) {
        self.invalidated.store(true, Ordering::Release);
        self.disconnect_all().await;
    }

    /// Reap only idle, unreferenced sessions. A jump tunnel owns a parent Arc.
    pub async fn reap(&self) {
        self.connect_locks
            .lock()
            .await
            .retain(|_, lock| Arc::strong_count(lock) > 1);
        self.failures
            .lock()
            .await
            .retain(|_, (last, _)| last.elapsed().as_secs() < 60);
        let victims = {
            let mut map = self.sessions.write().await;
            let ids = map
                .iter()
                .filter_map(|(id, s)| {
                    if s.is_closed() {
                        return Some(id.clone());
                    }
                    if Arc::strong_count(s) > 1
                        || !s
                            .touched
                            .lock()
                            .is_ok_and(|t| t.elapsed().as_secs() >= IDLE_SECS)
                    {
                        return None;
                    }
                    let slot = s.sftp_slot.try_lock().ok()?;
                    let idle = s.active_channels() == usize::from(slot.is_some())
                        && slot
                            .as_ref()
                            .is_none_or(|s| Arc::strong_count(&s.session) == 1);
                    idle.then(|| id.clone())
                })
                .collect::<Vec<_>>();
            ids.into_iter()
                .filter_map(|id| map.remove(&id))
                .collect::<Vec<_>>()
        };
        for s in victims {
            let _ = timeout(
                Duration::from_secs(1),
                s.handle.disconnect(Disconnect::ByApplication, "idle", "en"),
            )
            .await;
        }
    }

    async fn per_host_lock(&self, host_id: &str) -> Arc<Mutex<()>> {
        let mut map = self.connect_locks.lock().await;
        map.entry(host_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Returns an existing healthy multiplexed SSH session or establishes one (resolving ProxyJump chains).
    pub async fn get_or_connect(
        &self,
        host_id: &str,
        db: &Database,
        vault: &VaultManager,
    ) -> AppResult<Arc<ManagedSshSession>> {
        vault.ensure_unlocked().await?;

        if self.invalidated.load(Ordering::Acquire) {
            return Err(AppError::VaultLocked);
        }
        if let Some(g) = &vault.grant {
            let host = db
                .get_host(host_id.to_owned())
                .await?
                .ok_or(AppError::VaultLocked)?;
            g.pin(&host)?;
            return self.connect_single_hop(&host, None, db, vault).await;
        }
        // Only the interactive pool can use first-contact trust.
        if !self.strict
            && let Some(existing) = self.get_healthy_cached(host_id).await
        {
            return Ok(existing);
        }

        // Resolve full ProxyJump chain root-first (oldest jump -> ... -> target) with cycle check.
        let chain = resolve_jump_chain(host_id, db).await?;

        let mut parent_session: Option<Arc<ManagedSshSession>> = None;
        for hop in chain {
            parent_session = Some(
                self.connect_single_hop(&hop, parent_session.clone(), db, vault)
                    .await?,
            );
        }

        parent_session.ok_or_else(|| AppError::NotFound(format!("Host {host_id} not found")))
    }

    pub(crate) async fn get_healthy_cached(&self, host_id: &str) -> Option<Arc<ManagedSshSession>> {
        let guard = self.sessions.read().await;
        let cached = guard.get(host_id).filter(|s| !s.is_closed()).cloned();
        if let Some(session) = &cached {
            session.touch();
            REUSES.fetch_add(1, Ordering::Relaxed);
        }
        cached
    }

    pub(crate) async fn connect_single_hop(
        &self,
        host: &HostRecord,
        jump_parent: Option<Arc<ManagedSshSession>>,
        db: &Database,
        vault: &VaultManager,
    ) -> AppResult<Arc<ManagedSshSession>> {
        let lock = self.per_host_lock(&host.id).await;
        let _guard = lock.lock().await;
        if self.invalidated.load(Ordering::Acquire) {
            return Err(AppError::VaultLocked);
        }
        let pin = if let Some(g) = &vault.grant {
            Some(g.pin(host)?.to_string())
        } else if self.strict {
            Some(
                db.get_known_host(host.hostname.clone(), host.port)
                    .await?
                    .ok_or_else(|| {
                        AppError::BadRequest("SSH host key must be verified first".into())
                    })?
                    .fingerprint,
            )
        } else {
            None
        };
        if let Some(existing) = self.get_healthy_cached(&host.id).await {
            if existing.stamp == host.updated_at
                && pin.as_ref().is_none_or(|p| p == &existing.fingerprint)
            {
                return Ok(existing);
            }
            self.disconnect(&host.id).await;
        }
        if self
            .failures
            .lock()
            .await
            .get(&host.id)
            .is_some_and(|(when, attempts)| {
                when.elapsed() < Duration::from_secs(1u64 << (*attempts).min(4))
            })
        {
            BACKOFF.fetch_add(1, Ordering::Relaxed);
            return Err(AppError::Ssh("SSH connection cooling down".into()));
        }
        let mut elapsed = Timing(&CONNECT, Instant::now(), false);
        let connected = match connect_pinned(
            host,
            jump_parent.as_ref().map(|p| p.handle.as_ref()),
            db,
            vault,
            pin,
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                if matches!(e, AppError::Ssh(_)) {
                    self.failures
                        .lock()
                        .await
                        .entry(host.id.clone())
                        .and_modify(|(when, count)| {
                            *when = Instant::now();
                            *count = count.saturating_add(1)
                        })
                        .or_insert((Instant::now(), 0));
                }
                return Err(e);
            }
        };
        elapsed.2 = true;
        self.failures.lock().await.remove(&host.id);
        vault.ensure_unlocked().await?;
        let session = Arc::new(ManagedSshSession {
            host_id: host.id.clone(),
            hostname: host.hostname.clone(),
            port: host.port,
            algorithm: connected.algorithm,
            fingerprint: connected.fingerprint,
            connected_at: Utc::now().to_rfc3339(),
            handle: Arc::new(connected.handle),
            jump_parent,
            active_channels: Arc::new(AtomicUsize::new(0)),
            sftp_slot: Mutex::new(None),
            touched: Arc::new(std::sync::Mutex::new(Instant::now())),
            stamp: host.updated_at.clone(),
            invalidated: self.invalidated.clone(),
        });

        let mut map = self.sessions.write().await;
        if self.invalidated.load(Ordering::Acquire)
            || map.len() >= 128 && !map.contains_key(&host.id)
        {
            drop(map);
            let _ = session
                .handle
                .disconnect(Disconnect::ByApplication, "limit", "en")
                .await;
            return Err(AppError::Ssh("SSH pool unavailable".into()));
        }
        map.insert(host.id.clone(), session.clone());
        tracing::info!(
            host_id = %host.id,
            hostname = %host.hostname,
            port = host.port,
            fingerprint = %session.fingerprint,
            "SSH multiplexed session established"
        );
        Ok(session)
    }

    pub async fn status_snapshot(&self) -> HashMap<String, ConnectionMetrics> {
        let guard = self.sessions.read().await;
        let mut out = HashMap::with_capacity(guard.len());
        for (id, session) in guard.iter() {
            if !session.is_closed() {
                out.insert(
                    id.clone(),
                    ConnectionMetrics {
                        connected: true,
                        active_channels: session.active_channels(),
                    },
                );
            }
        }
        out
    }

    pub async fn host_status(&self, host_id: &str) -> ConnectionMetrics {
        let guard = self.sessions.read().await;
        match guard.get(host_id) {
            Some(s) if !s.is_closed() => ConnectionMetrics {
                connected: true,
                active_channels: s.active_channels(),
            },
            _ => ConnectionMetrics::default(),
        }
    }

    pub async fn disconnect(&self, host_id: &str) -> bool {
        self.failures.lock().await.remove(host_id);
        let removed: Vec<Arc<ManagedSshSession>> = {
            let mut map = self.sessions.write().await;
            let to_remove: Vec<String> = map
                .iter()
                .filter(|(id, s)| id.as_str() == host_id || s.depends_on(host_id))
                .map(|(id, _)| id.clone())
                .collect();
            let mut list = Vec::with_capacity(to_remove.len());
            for id in to_remove {
                if let Some(s) = map.remove(&id) {
                    list.push(s);
                }
            }
            list
        };

        let found = !removed.is_empty();
        for session in removed {
            let _ = session
                .handle
                .disconnect(Disconnect::ByApplication, "disconnected by user", "en")
                .await;
        }
        found
    }

    pub async fn disconnect_all(&self) {
        let sessions: Vec<Arc<ManagedSshSession>> = {
            let mut map = self.sessions.write().await;
            map.drain().map(|(_, s)| s).collect()
        };
        for session in sessions {
            let _ = session
                .handle
                .disconnect(Disconnect::ByApplication, "vault locked or shutdown", "en")
                .await;
        }
    }
}

/// Resolves `[jump_root, ..., target]` validating that no jump cycles exist.
async fn resolve_jump_chain(target_id: &str, db: &Database) -> AppResult<Vec<HostRecord>> {
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut current_id = Some(target_id.to_string());

    while let Some(id) = current_id {
        if !visited.insert(id.clone()) {
            return Err(AppError::BadRequest(
                "Cyclic ProxyJump configuration detected".to_string(),
            ));
        }
        if chain.len() > MAX_JUMP_DEPTH {
            return Err(AppError::BadRequest(format!(
                "ProxyJump chain exceeds maximum depth of {MAX_JUMP_DEPTH}"
            )));
        }
        let host = db
            .get_host(id.clone())
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Host '{id}' not found")))?;
        current_id = host.jump_host_id.clone();
        chain.push(host);
    }

    chain.reverse();
    Ok(chain)
}
