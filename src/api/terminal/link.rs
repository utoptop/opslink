//! A single PTY task owns the SSH channel. Only its browser transport changes.
use super::{Message, TerminalQuery, UnlockedAuth, WebSocket};
use bytes::Bytes;
use futures_util::SinkExt;
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use tokio::sync::{RwLock, mpsc};
use tokio::time::{Duration, Instant, timeout};

pub(super) const HEARTBEAT: Duration = Duration::from_secs(20);
pub(super) const GRACE: Duration = Duration::from_secs(30 * 60);
const STALE: Duration = Duration::from_secs(75);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_LINKS: usize = 64;
const REPLAY_SIZE: usize = 256 * 1024;

pub(super) struct Attachment {
    pub socket: WebSocket,
    pub offset: u64,
    pub cols: u32,
    pub rows: u32,
}

struct Slot {
    session: String,
    host: String,
    epoch: Option<String>,
    tx: mpsc::Sender<Attachment>,
}

impl Slot {
    fn matches(&self, session: &str, host: &str, epoch: Option<&str>) -> bool {
        self.session == session && self.host == host && self.epoch.as_deref() == epoch
    }
}

#[derive(Default)]
pub(crate) struct TerminalLinks(RwLock<HashMap<String, Slot>>);

impl TerminalLinks {
    pub(super) async fn register(
        &self,
        id: &str,
        auth: &UnlockedAuth,
        host: &str,
        tx: mpsc::Sender<Attachment>,
    ) -> bool {
        let mut links = self.0.write().await;
        if links.len() >= MAX_LINKS {
            return false;
        }
        links.insert(
            id.to_owned(),
            Slot {
                session: auth.session.token_hash.clone(),
                host: host.to_owned(),
                epoch: auth.session.identity.grant.clone(),
                tx,
            },
        );
        true
    }

    pub(super) async fn remove(&self, id: &str) {
        self.0.write().await.remove(id);
    }

    pub(super) async fn resume(
        &self,
        socket: WebSocket,
        auth: &UnlockedAuth,
        host: &str,
        query: TerminalQuery,
    ) {
        let tx = self
            .0
            .read()
            .await
            .get(query.resume_id.as_deref().unwrap_or_default())
            .filter(|slot| {
                slot.matches(
                    &auth.session.token_hash,
                    host,
                    auth.session.identity.grant.as_deref(),
                )
            })
            .map(|slot| slot.tx.clone());
        let socket = if let (Some(tx), Some(offset)) = (tx, query.offset) {
            match tx.try_send(Attachment {
                socket,
                offset,
                cols: query.cols.unwrap_or(100).clamp(10, 500),
                rows: query.rows.unwrap_or(30).clamp(4, 200),
            }) {
                Ok(()) => return,
                Err(err) => err.into_inner().socket,
            }
        } else {
            socket
        };
        gone(socket).await;
    }
}

pub(super) async fn gone(mut socket: WebSocket) {
    let _ = timeout(WRITE_TIMEOUT, async {
        let msg =
            json!({"type":"error","code":"TERMINAL_GONE","error":"原终端已失效，请手动新建连接"});
        let _ = socket.send(Message::Text(msg.to_string().into())).await;
        let _ = socket.close().await;
    })
    .await;
}

/// Owner-only, memory-only. Never expose this buffer to the shared AI mirror.
/// Offsets count wire bytes (including incomplete UTF-8 and ANSI sequences).
#[derive(Default)]
pub(super) struct Replay {
    bytes: VecDeque<u8>,
    end: u64,
}

impl Replay {
    pub fn append(&mut self, data: &[u8]) {
        self.end += data.len() as u64;
        let tail = &data[data.len().saturating_sub(REPLAY_SIZE)..];
        let drop = (self.bytes.len() + tail.len()).saturating_sub(REPLAY_SIZE);
        self.bytes.drain(..drop);
        self.bytes.extend(tail);
    }

    pub fn since(&mut self, offset: u64) -> Option<(u64, Bytes)> {
        if offset > self.end {
            return None;
        }
        let first = self.end - self.bytes.len() as u64;
        let bytes = self.bytes.make_contiguous();
        let mut start = offset.saturating_sub(first) as usize;
        if offset < first {
            // An overrun may cut a control sequence or a UTF-8 codepoint.
            start = bytes.iter().position(|&b| b == b'\n').map_or_else(
                || bytes.iter().take_while(|&&b| b & 0xc0 == 0x80).count(),
                |pos| pos + 1,
            );
        }
        Some((
            first + start as u64,
            Bytes::copy_from_slice(&bytes[start..]),
        ))
    }
}

pub(super) struct Browser {
    pub socket: Option<WebSocket>,
    seen: Instant,
}

impl Browser {
    pub fn new(socket: WebSocket) -> Self {
        Self {
            socket: Some(socket),
            seen: Instant::now(),
        }
    }

    pub async fn recv(&mut self) -> Option<Result<Message, axum::Error>> {
        let socket = self.socket.as_mut()?;
        let frame = socket.recv().await;
        self.seen = Instant::now();
        frame
    }

    pub async fn send(&mut self, frame: Message) {
        if let Some(ws) = self.socket.as_mut()
            && !matches!(timeout(WRITE_TIMEOUT, ws.send(frame)).await, Ok(Ok(())))
        {
            self.socket = None;
        }
    }

    pub async fn heartbeat(&mut self) {
        if self.seen.elapsed() >= STALE {
            self.socket = None;
        } else {
            self.send(Message::Ping(Bytes::new())).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_tracks_wire_bytes_not_characters() {
        let mut replay = Replay::default();
        let bytes = "开始\x1b[32m🐧你好".as_bytes();
        for part in bytes.chunks(2) {
            replay.append(part);
        }
        for i in 0..=bytes.len() {
            let (start, tail) = replay.since(i as u64).unwrap();
            assert_eq!(start, i as u64);
            assert_eq!(tail.as_ref(), &bytes[i..]);
        }
        assert!(replay.since(bytes.len() as u64 + 1).is_none());
    }

    #[test]
    fn replay_bounded_reports_gap_and_preserves_utf8() {
        let mut replay = Replay::default();
        replay.append(&vec![b'x'; REPLAY_SIZE + 800]);
        replay.append("line\n新行".as_bytes());
        assert_eq!(replay.bytes.len(), REPLAY_SIZE);
        let (start, tail) = replay.since(1).unwrap();
        assert_eq!(start + tail.len() as u64, replay.end);
        assert_eq!(tail.as_ref(), "新行".as_bytes());
    }

    #[test]
    fn must_match_original_login_host_and_unlock() {
        let slot = Slot {
            session: "one".into(),
            host: "alpha".into(),
            epoch: Some("e".into()),
            tx: mpsc::channel(1).0,
        };
        assert!(slot.matches("one", "alpha", Some("e")));
        assert!(!slot.matches("two", "alpha", Some("e")));
        assert!(!slot.matches("one", "beta", Some("e")));
        assert!(!slot.matches("one", "alpha", Some("f")));
    }
}
