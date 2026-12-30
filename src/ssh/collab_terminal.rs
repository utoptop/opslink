use std::collections::{HashMap, VecDeque};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::{RwLock, mpsc};
use uuid::Uuid;

use crate::ai::redactor::redact_sensitive;
use crate::error::{AppError, AppResult};

const MAX_SHARED_LINES: usize = 350;
const MAX_SHARED_BYTES: usize = 64 * 1024;

/// A separate incremental decoder per PTY stream. Keep at most one bounded
/// unfinished line, and discard PEM bodies even when split over many packets.
#[derive(Default)]
struct Mirror {
    decoder: super::PlainStream,
    fragment: String,
    overflow: bool,
    pem: bool,
}
impl Mirror {
    fn append(&mut self, input: &str) -> Option<String> {
        let line = input.trim_end_matches('\n');
        if !self.overflow {
            let remaining = 2048usize.saturating_sub(self.fragment.len());
            self.fragment
                .push_str(&line[..line.floor_char_boundary(remaining.min(line.len()))]);
            self.overflow = line.len() > remaining;
        }
        if !input.ends_with('\n') {
            return None;
        }
        let mut text = std::mem::take(&mut self.fragment);
        if std::mem::take(&mut self.overflow) {
            text.push('…')
        }
        let start = text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----");
        let end = text.contains("-----END ") && text.contains("PRIVATE KEY-----");
        if start || self.pem {
            self.pem = !end;
            return start.then(|| "[REDACTED_PRIVATE_KEY]".into());
        }
        Some(text)
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct SharedTerminalMeta {
    pub terminal_id: String,
    pub host_id: String,
    pub host_name: String,
    pub shared: bool,
    pub control_enabled: bool,
    pub shared_since: Option<String>,
    pub last_output_at: Option<String>,
    pub buffered_lines: usize,
    pub buffered_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SharedTerminalExcerpt {
    pub terminal_id: String,
    pub host_id: String,
    pub host_name: String,
    pub control_enabled: bool,
    pub shared_since: Option<String>,
    pub last_output_at: Option<String>,
    pub total_buffered_lines: usize,
    pub returned_lines: usize,
    pub output_redacted: String,
    pub read_only_notice: &'static str,
}

struct TerminalRecord {
    terminal_id: String,
    owner_username: String,
    attached: bool,
    host_id: String,
    host_name: String,
    shared: bool,
    control_enabled: bool,
    input_tx: Option<mpsc::Sender<Bytes>>,
    control_grant: Uuid,
    shared_since: Option<DateTime<Utc>>,
    last_output_at: Option<DateTime<Utc>>,
    lines: VecDeque<String>,
    streams: [Mirror; 2],
    total_bytes: usize,
}

impl TerminalRecord {
    fn meta(&self) -> SharedTerminalMeta {
        SharedTerminalMeta {
            terminal_id: self.terminal_id.clone(),
            host_id: self.host_id.clone(),
            host_name: self.host_name.clone(),
            shared: self.shared,
            control_enabled: self.control_enabled && self.input_tx.is_some(),
            shared_since: self.shared_since.map(|t| t.to_rfc3339()),
            last_output_at: self.last_output_at.map(|t| t.to_rfc3339()),
            buffered_lines: self.lines.len(),
            buffered_bytes: self.total_bytes,
        }
    }

    fn clear_buffer(&mut self) {
        self.lines.clear();
        self.streams = Default::default();
        self.total_bytes = 0;
    }

    fn push_raw_output(&mut self, raw_bytes: &[u8], stderr: bool) {
        if !self.shared || raw_bytes.is_empty() {
            return;
        }
        let index = usize::from(stderr);
        let text = self.streams[index].decoder.push(raw_bytes);
        if text.is_empty() {
            return;
        }
        self.last_output_at = Some(Utc::now());
        for segment in text.split_inclusive('\n') {
            if let Some(line) = self.streams[index].append(segment) {
                self.push_line(&line)
            }
        }
    }

    fn push_line(&mut self, raw_line: &str) {
        let trimmed = raw_line.trim_end();
        if trimmed.is_empty() {
            return;
        }
        let redacted = redact_sensitive(trimmed);
        let bounded = if redacted.len() > 1024 {
            let cut = redacted.floor_char_boundary(1024);
            format!("{}…", &redacted[..cut])
        } else {
            redacted
        };

        self.total_bytes += bounded.len();
        self.lines.push_back(bounded);
        while self.lines.len() > MAX_SHARED_LINES || self.total_bytes > MAX_SHARED_BYTES {
            if let Some(old) = self.lines.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(old.len());
            } else {
                break;
            }
        }
    }
}

/// Only owner-shared PTY output is readable. Input needs a separate explicit grant.
/// External requests are bound to the exact grant under which they were created.
#[derive(Default)]
pub struct CollabTerminalHub {
    terminals: RwLock<HashMap<String, TerminalRecord>>,
}

impl CollabTerminalHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn register(&self, owner_username: &str, host_id: &str, host_name: &str) -> String {
        self.register_with_input(owner_username, host_id, host_name, None)
            .await
    }

    /// Registers a live interactive PTY terminal along with an optional bounded input bridge.
    /// Both `shared` and `control_enabled` default to `false` until explicitly opted in by the owner.
    pub async fn register_with_input(
        &self,
        owner_username: &str,
        host_id: &str,
        host_name: &str,
        input_tx: Option<mpsc::Sender<Bytes>>,
    ) -> String {
        let terminal_id = Uuid::new_v4().to_string();
        let rec = TerminalRecord {
            terminal_id: terminal_id.clone(),
            owner_username: owner_username.to_string(),
            attached: true,
            host_id: host_id.to_string(),
            host_name: host_name.to_string(),
            shared: false,
            control_enabled: false,
            input_tx,
            control_grant: Uuid::new_v4(),
            shared_since: None,
            last_output_at: None,
            lines: VecDeque::new(),
            streams: Default::default(),
            total_bytes: 0,
        };
        let mut map = self.terminals.write().await;
        map.insert(terminal_id.clone(), rec);
        terminal_id
    }

    pub async fn unregister(&self, terminal_id: &str) {
        let mut map = self.terminals.write().await;
        if let Some(mut rec) = map.remove(terminal_id) {
            rec.control_enabled = false;
            rec.input_tx = None;
            rec.clear_buffer();
        }
    }

    /// Detachment revokes AI grants. Never restore a sender independently
    /// revoked by a host or vault change.
    pub(crate) async fn set_attached(&self, id: &str, attached: bool) -> bool {
        let mut map = self.terminals.write().await;
        let Some(rec) = map.get_mut(id) else {
            return false;
        };
        if rec.input_tx.is_none() {
            return false;
        }
        rec.attached = attached;
        rec.shared = false;
        rec.control_enabled = false;
        rec.shared_since = None;
        rec.clear_buffer();
        true
    }

    /// Enables or disables collaborative read-only sharing for a terminal owned by `owner_username`.
    pub async fn set_shared(
        &self,
        owner_username: &str,
        terminal_id: &str,
        enabled: bool,
    ) -> AppResult<SharedTerminalMeta> {
        let mut map = self.terminals.write().await;
        let Some(rec) = map.get_mut(terminal_id) else {
            return Err(AppError::NotFound(format!(
                "Terminal session '{terminal_id}' not found"
            )));
        };
        if rec.owner_username != owner_username {
            return Err(AppError::Unauthorized(
                "Cannot change sharing state of another user's terminal".to_string(),
            ));
        }
        if enabled && !rec.attached {
            return Err(AppError::Conflict("Terminal is disconnected".into()));
        }
        rec.shared = enabled;
        if enabled {
            if rec.shared_since.is_none() {
                rec.shared_since = Some(Utc::now());
            }
        } else {
            rec.control_enabled = false;
            rec.shared_since = None;
            rec.clear_buffer();
        }
        Ok(rec.meta())
    }

    /// Explicitly enables or revokes live AI PTY control on a terminal owned by `owner_username`.
    /// Enabling AI control automatically enables output observation so AI sees live results.
    pub async fn set_control(
        &self,
        owner_username: &str,
        terminal_id: &str,
        enabled: bool,
    ) -> AppResult<SharedTerminalMeta> {
        let mut map = self.terminals.write().await;
        let Some(rec) = map.get_mut(terminal_id) else {
            return Err(AppError::NotFound(format!(
                "Terminal session '{terminal_id}' not found"
            )));
        };
        if rec.owner_username != owner_username {
            return Err(AppError::Unauthorized(
                "Cannot change AI control state of another user's terminal".to_string(),
            ));
        }
        if enabled && (!rec.attached || rec.input_tx.is_none()) {
            return Err(AppError::Conflict(
                "Terminal input channel is not available on this session".to_string(),
            ));
        }
        if enabled && !rec.control_enabled {
            rec.control_grant = Uuid::new_v4();
        }
        rec.control_enabled = enabled;
        if enabled {
            rec.shared = true;
            if rec.shared_since.is_none() {
                rec.shared_since = Some(Utc::now());
            }
        }
        Ok(rec.meta())
    }

    pub(crate) async fn control_grant(
        &self,
        owner: &str,
        host: &str,
        tab: &str,
    ) -> AppResult<Uuid> {
        let map = self.terminals.read().await;
        map.get(tab)
            .filter(|r| {
                r.owner_username == owner
                    && r.host_id == host
                    && r.shared
                    && r.control_enabled
                    && r.input_tx.is_some()
            })
            .map(|r| r.control_grant)
            .ok_or_else(|| {
                AppError::BadRequest("Enable sharing and AI control on the terminal first".into())
            })
    }
    pub(crate) async fn send_controlled(
        &self,
        owner: &str,
        host: &str,
        tab: &str,
        input: &str,
        grant: &str,
    ) -> AppResult<Option<String>> {
        // Recheck and enqueue while holding the same read lock. Never wait for a
        // stalled PTY after the owner has revoked or re-enabled sharing.
        let map = self.terminals.read().await;
        let rec = map
            .get(tab)
            .filter(|r| {
                r.owner_username == owner
                    && r.host_id == host
                    && r.shared
                    && r.control_enabled
                    && r.control_grant.to_string() == grant
                    && !input.is_empty()
                    && input.len() <= 4096
            })
            .ok_or_else(|| AppError::Conflict("Terminal control grant changed".into()))?;
        rec.input_tx
            .as_ref()
            .ok_or_else(|| AppError::Conflict("Terminal closed".into()))?
            .try_send(Bytes::copy_from_slice(input.as_bytes()))
            .map_err(|_| AppError::Conflict("Terminal closed or busy".into()))?;
        Ok(rec.last_output_at.map(|t| t.to_rfc3339()))
    }

    /// Sends input bytes directly into a live interactive PTY terminal owned by `owner_username`.
    /// When `require_ai_control` is `true` (AI tool calls), strictly enforces `control_enabled == true`.
    /// When `require_ai_control` is `false` (explicit human click in UI), enforces owner + active session.
    pub async fn send_input(
        &self,
        owner_username: &str,
        host_id: Option<&str>,
        terminal_id: &str,
        data: &str,
        require_ai_control: bool,
    ) -> AppResult<SharedTerminalMeta> {
        if data.is_empty() || data.len() > 4096 {
            return Err(AppError::BadRequest(
                "Terminal input payload must be 1..4096 bytes".to_string(),
            ));
        }
        let meta = {
            let map = self.terminals.read().await;
            let Some(rec) = map.get(terminal_id) else {
                return Err(AppError::NotFound(format!(
                    "Terminal session '{terminal_id}' not found"
                )));
            };
            if rec.owner_username != owner_username {
                return Err(AppError::Unauthorized(
                    "Cross-user terminal write denied".to_string(),
                ));
            }
            if let Some(hid) = host_id
                && rec.host_id != hid
            {
                return Err(AppError::Unauthorized(
                    "Cross-host terminal write denied".to_string(),
                ));
            }
            if require_ai_control && !rec.control_enabled {
                return Err(AppError::Unauthorized(
                    "AI terminal takeover is disabled on this tab. Enable 'AI 接管终端' on the terminal tab first.".to_string(),
                ));
            }
            let Some(tx) = rec.input_tx.clone() else {
                return Err(AppError::Conflict(
                    "Terminal input bridge is closed".to_string(),
                ));
            };
            tx.try_send(Bytes::copy_from_slice(data.as_bytes()))
                .map_err(|_| {
                    AppError::Conflict("Terminal PTY stream closed or busy".to_string())
                })?;
            rec.meta()
        };
        Ok(meta)
    }

    /// Checks whether a specific terminal owned by `owner_username` on `host_id` has live AI control enabled.
    pub async fn is_control_enabled(
        &self,
        owner_username: &str,
        host_id: &str,
        terminal_id: Option<&str>,
    ) -> bool {
        let map = self.terminals.read().await;
        if let Some(tid) = terminal_id.filter(|s| !s.trim().is_empty()) {
            map.get(tid.trim()).is_some_and(|r| {
                r.owner_username == owner_username
                    && r.host_id == host_id
                    && r.control_enabled
                    && r.input_tx.is_some()
            })
        } else {
            map.values().any(|r| {
                r.owner_username == owner_username
                    && r.host_id == host_id
                    && r.control_enabled
                    && r.input_tx.is_some()
            })
        }
    }

    /// Reads the owner's live redacted terminal tail (used by the right-side Terminal AI Drawer).
    pub async fn read_owner_tail(
        &self,
        owner_username: &str,
        terminal_id: &str,
        tail_lines: usize,
    ) -> AppResult<SharedTerminalExcerpt> {
        let limit = tail_lines.clamp(10, 300);
        let map = self.terminals.read().await;
        let Some(rec) = map.get(terminal_id.trim()) else {
            return Err(AppError::NotFound(format!(
                "Terminal session '{terminal_id}' not found"
            )));
        };
        if rec.owner_username != owner_username {
            return Err(AppError::Unauthorized(
                "Cross-user terminal tail read denied".to_string(),
            ));
        }
        Ok(build_excerpt(rec, limit))
    }

    /// Records SSH output bytes ONLY if the user explicitly enabled sharing on this terminal.
    pub async fn record_output(&self, terminal_id: &str, data: &[u8]) {
        self.record_stream(terminal_id, data, false).await;
    }
    pub(crate) async fn record_stream(&self, terminal_id: &str, data: &[u8], stderr: bool) {
        // Fast read check to avoid write lock contention on unshared terminals.
        {
            let map = self.terminals.read().await;
            if !map.get(terminal_id).is_some_and(|r| r.shared) {
                return;
            }
        }
        let mut map = self.terminals.write().await;
        if let Some(rec) = map.get_mut(terminal_id) {
            rec.push_raw_output(data, stderr);
        }
    }

    /// Lists terminals belonging to `owner_username` (optionally filtered by `host_id`).
    pub async fn list_for_user(
        &self,
        owner_username: &str,
        host_id: Option<&str>,
    ) -> Vec<SharedTerminalMeta> {
        let map = self.terminals.read().await;
        let mut out: Vec<SharedTerminalMeta> = map
            .values()
            .filter(|r| {
                r.owner_username == owner_username && host_id.is_none_or(|hid| r.host_id == hid)
            })
            .map(TerminalRecord::meta)
            .collect();
        out.sort_by(|a, b| {
            b.shared
                .cmp(&a.shared)
                .then(a.terminal_id.cmp(&b.terminal_id))
        });
        out
    }

    /// Reads redacted output from user-authorized shared terminal(s) strictly scoped to `(owner_username, host_id)`.
    pub async fn read_shared_output(
        &self,
        owner_username: &str,
        host_id: &str,
        terminal_id: Option<&str>,
        tail_lines: usize,
    ) -> AppResult<Vec<SharedTerminalExcerpt>> {
        let limit = tail_lines.clamp(10, 300);
        let map = self.terminals.read().await;

        if let Some(tid) = terminal_id.filter(|s| !s.trim().is_empty()) {
            let Some(rec) = map.get(tid.trim()) else {
                return Err(AppError::NotFound(format!(
                    "Shared terminal '{tid}' not found"
                )));
            };
            if rec.owner_username != owner_username {
                return Err(AppError::Unauthorized(
                    "Cross-user terminal read denied".to_string(),
                ));
            }
            if rec.host_id != host_id {
                return Err(AppError::Unauthorized(
                    "Cross-host terminal read denied".to_string(),
                ));
            }
            if !rec.shared {
                return Err(AppError::Unauthorized(
                    "Terminal sharing is not enabled by the user on this terminal".to_string(),
                ));
            }
            return Ok(vec![build_excerpt(rec, limit)]);
        }

        let mut results = Vec::new();
        for rec in map.values() {
            if rec.owner_username == owner_username && rec.host_id == host_id && rec.shared {
                results.push(build_excerpt(rec, limit));
            }
        }
        Ok(results)
    }

    /// Clears all shared buffers & revokes AI control for a host (e.g. host disconnected/deleted).
    pub async fn clear_for_host(&self, host_id: &str) {
        let mut map = self.terminals.write().await;
        for rec in map.values_mut() {
            if rec.host_id == host_id {
                rec.shared = false;
                rec.control_enabled = false;
                rec.input_tx = None;
                rec.shared_since = None;
                rec.clear_buffer();
            }
        }
    }

    /// Revokes all terminal sharing + AI control and clears buffers (e.g. Vault locked).
    pub async fn clear_all(&self) {
        let mut map = self.terminals.write().await;
        for rec in map.values_mut() {
            rec.shared = false;
            rec.control_enabled = false;
            rec.input_tx = None;
            rec.shared_since = None;
            rec.clear_buffer();
        }
    }
}

fn build_excerpt(rec: &TerminalRecord, limit: usize) -> SharedTerminalExcerpt {
    let skip = rec.lines.len().saturating_sub(limit);
    let mut collected: Vec<String> = rec.lines.iter().skip(skip).cloned().collect();
    for stream in &rec.streams {
        if !stream.pem && !stream.fragment.trim().is_empty() {
            collected.push(redact_sensitive(stream.fragment.trim()));
        }
    }
    let returned = collected.len();
    let control_active = rec.control_enabled && rec.input_tx.is_some();
    SharedTerminalExcerpt {
        terminal_id: rec.terminal_id.clone(),
        host_id: rec.host_id.clone(),
        host_name: rec.host_name.clone(),
        control_enabled: control_active,
        shared_since: rec.shared_since.map(|t| t.to_rfc3339()),
        last_output_at: rec.last_output_at.map(|t| t.to_rfc3339()),
        total_buffered_lines: rec.lines.len(),
        returned_lines: returned,
        output_redacted: collected.join("\n"),
        read_only_notice: if control_active {
            "LIVE AI TERMINAL CONTROL ENABLED by owner on this tab. You may inspect screen output and send commands via terminal_send_input."
        } else {
            "READ-ONLY terminal observation. Human operator controls terminal input. Suggest commands or use propose_action for host modifications."
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn transport_loss_revokes_control_until_new_explicit_grant() {
        let hub = CollabTerminalHub::new();
        let (tx, _rx) = mpsc::channel(1);
        let id = hub.register_with_input("owner", "h", "host", Some(tx)).await;
        hub.set_control("owner", &id, true).await.unwrap();
        let grant = hub.control_grant("owner", "h", &id).await.unwrap();
        assert!(hub.set_attached(&id, false).await);
        assert!(hub.set_control("owner", &id, true).await.is_err());
        assert!(hub.set_shared("owner", &id, true).await.is_err());
        assert!(hub.set_attached(&id, true).await);
        assert!(hub.control_grant("owner", "h", &id).await.is_err());
        hub.set_control("owner", &id, true).await.unwrap();
        assert_ne!(hub.control_grant("owner", "h", &id).await.unwrap(), grant);
        hub.clear_for_host("h").await;
        assert!(!hub.set_attached(&id, true).await);
    }

    #[tokio::test]
    async fn terminal_sharing_strips_ansi_redacts_secrets_and_enforces_isolation() {
        let hub = CollabTerminalHub::new();
        let tid = hub.register("alice", "host-dm", "dm").await;

        // Unshared terminal ignores output
        hub.record_output(&tid, b"unshared output\n").await;
        assert!(
            hub.read_shared_output("alice", "host-dm", Some(&tid), 50)
                .await
                .is_err()
        );

        // Enable sharing by owner
        hub.set_shared("alice", &tid, true).await.unwrap();
        hub.record_output(
            &tid,
            b"\x1b[32mroot@dm:~#\x1b[0m echo ok\nAuthorization: Bearer super_secret_token_12345\n",
        )
        .await;

        // Cross-user and cross-host denied
        assert!(hub.set_shared("bob", &tid, false).await.is_err());
        assert!(
            hub.read_shared_output("bob", "host-dm", Some(&tid), 50)
                .await
                .is_err()
        );
        assert!(
            hub.read_shared_output("alice", "host-other", Some(&tid), 50)
                .await
                .is_err()
        );

        // Owner reads clean ANSI-stripped, secret-redacted output
        let excerpts = hub
            .read_shared_output("alice", "host-dm", Some(&tid), 50)
            .await
            .unwrap();
        assert_eq!(excerpts.len(), 1);
        assert!(excerpts[0].output_redacted.contains("root@dm:~# echo ok"));
        assert!(!excerpts[0].output_redacted.contains("\x1b["));
        assert!(
            !excerpts[0]
                .output_redacted
                .contains("super_secret_token_12345")
        );

        // Turning sharing off clears buffer
        hub.set_shared("alice", &tid, false).await.unwrap();
        assert!(
            hub.read_shared_output("alice", "host-dm", None, 50)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn fragmented_streams_strip_escapes_and_private_key_bodies() {
        let hub = CollabTerminalHub::new();
        let id = hub.register("owner", "host", "name").await;
        hub.set_shared("owner", &id, true).await.unwrap();
        let a = "中文😃\x1b[33m色彩\x1b[0m\n-----BEGIN OPENSSH PRIVATE KEY-----\nhidden-body\n-----END OPENSSH PRIVATE KEY-----\n";
        let b = "出错🙂\x1b]52;c;hide-me\x07\n".as_bytes();
        for (i, byte) in a.bytes().enumerate() {
            hub.record_stream(&id, &[byte], false).await;
            if let Some(other) = b.get(i) {
                hub.record_stream(&id, &[*other], true).await;
            }
        }
        let text = hub
            .read_owner_tail("owner", &id, 10)
            .await
            .unwrap()
            .output_redacted;
        assert!(text.contains("中文😃色彩") && text.contains("出错🙂"));
        assert!(!text.contains("hidden-body") && !text.contains("hide-me"));
        assert!(!text.contains('�'));
    }
}
