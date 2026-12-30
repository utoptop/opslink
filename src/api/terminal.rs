use axum::Json;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::response::Response;
use bytes::Bytes;
use futures_util::SinkExt;
use russh::ChannelMsg;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep_until};

use crate::db::models::NewAuditLog;
use crate::error::{AppError, AppResult};
use crate::security::auth::UnlockedAuth;
use crate::state::AppState;

mod link;
pub(crate) use link::TerminalLinks;

#[derive(Deserialize)]
pub struct TerminalQuery {
    pub cols: Option<u32>,
    pub rows: Option<u32>,
    #[serde(default)]
    pub resumable: bool,
    pub resume_id: Option<String>,
    pub offset: Option<u64>,
}

#[derive(Deserialize)]
pub struct SharedTerminalsQuery {
    pub host_id: Option<String>,
}

#[derive(Deserialize)]
pub struct ShareTerminalRequest {
    pub enabled: bool,
}

#[derive(Deserialize)]
pub struct SendTerminalInputRequest {
    #[serde(alias = "command")]
    pub data: String,
    #[serde(default = "default_true")]
    pub execute: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct TerminalTailQuery {
    #[serde(alias = "tail_lines")]
    pub lines: Option<usize>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientWsMessage {
    Input { data: String },
    Resize { cols: u32, rows: u32 },
    Share { enabled: bool },
    AiControl { enabled: bool },
    Ping,
}

pub async fn list_shared_terminals(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Query(query): Query<SharedTerminalsQuery>,
) -> AppResult<Json<Value>> {
    let list = state
        .collab_terminals
        .list_for_user(
            &auth.session.identity.username,
            query.host_id.as_deref().filter(|s| !s.is_empty()),
        )
        .await;
    Ok(Json(json!({ "terminals": list })))
}

pub async fn set_terminal_share(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(terminal_id): Path<String>,
    Json(req): Json<ShareTerminalRequest>,
) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username;
    let meta = state
        .collab_terminals
        .set_shared(&owner, &terminal_id, req.enabled)
        .await?;
    let _ = state
        .db
        .insert_audit_log(NewAuditLog {
            category: "ai_collab_terminal".to_string(),
            host_id: Some(meta.host_id.clone()),
            host_name: Some(meta.host_name.clone()),
            action: if req.enabled {
                "share_enabled".to_string()
            } else {
                "share_disabled".to_string()
            },
            summary: format!(
                "User '{owner}' {} read-only AI terminal sharing on '{}'",
                if req.enabled { "enabled" } else { "disabled" },
                meta.host_name
            ),
            status: "ok".to_string(),
            details_json: json!({
                "terminal_id": meta.terminal_id,
                "owner": owner,
                "shared": req.enabled,
            })
            .to_string(),
        })
        .await;
    Ok(Json(json!({ "terminal": meta })))
}

pub async fn set_terminal_control(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(terminal_id): Path<String>,
    Json(req): Json<ShareTerminalRequest>,
) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username;
    let meta = state
        .collab_terminals
        .set_control(&owner, &terminal_id, req.enabled)
        .await?;
    let _ = state
        .db
        .insert_audit_log(NewAuditLog {
            category: "ai_collab_terminal".to_string(),
            host_id: Some(meta.host_id.clone()),
            host_name: Some(meta.host_name.clone()),
            action: if req.enabled {
                "ai_control_enabled".to_string()
            } else {
                "ai_control_disabled".to_string()
            },
            summary: format!(
                "User '{owner}' {} live AI terminal control on '{}'",
                if req.enabled { "enabled" } else { "disabled" },
                meta.host_name
            ),
            status: "ok".to_string(),
            details_json: json!({
                "terminal_id": meta.terminal_id,
                "owner": owner,
                "control_enabled": meta.control_enabled,
                "shared": meta.shared,
            })
            .to_string(),
        })
        .await;
    Ok(Json(json!({ "terminal": meta })))
}

pub async fn send_terminal_input(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(terminal_id): Path<String>,
    Json(req): Json<SendTerminalInputRequest>,
) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username;
    let mut payload = req.data.replace(['\r', '\n'], "");
    if req.execute {
        payload.push('\r');
    }
    let meta = state
        .collab_terminals
        .send_input(&owner, None, &terminal_id, &payload, false)
        .await?;
    state
        .db
        .insert_audit_log(NewAuditLog {
            category: "ai_collab_terminal".into(),
            host_id: Some(meta.host_id.clone()),
            host_name: Some(meta.host_name.clone()),
            action: "terminal_input".into(),
            summary: format!("{owner} · Web terminal"),
            status: "queued".into(),
            details_json: json!({"terminal_id":terminal_id,"execute":req.execute}).to_string(),
        })
        .await?;
    Ok(Json(json!({ "ok": true, "terminal": meta })))
}

pub async fn read_terminal_tail(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(terminal_id): Path<String>,
    Query(query): Query<TerminalTailQuery>,
) -> AppResult<Json<Value>> {
    let excerpt = state
        .collab_terminals
        .read_owner_tail(
            &auth.session.identity.username,
            &terminal_id,
            query.lines.unwrap_or(120),
        )
        .await?;
    Ok(Json(json!({ "terminal": excerpt })))
}

pub async fn ws_terminal(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Path(host_id): Path<String>,
    Query(query): Query<TerminalQuery>,
) -> Response {
    let cols = query.cols.unwrap_or(100).clamp(10, 500);
    let rows = query.rows.unwrap_or(30).clamp(4, 200);
    ws.max_message_size(1024 * 1024).on_upgrade(move |socket| async move {
        // A resume is never allowed to fall back to opening a new shell.
        if query.resume_id.is_some() || query.offset.is_some() {
            state.terminal_links.resume(socket, &auth, &host_id, query).await;
            return;
        }
        // Cancel blocked SSH/socket I/O on expiry and remove the shared tab
        // even when cancellation interrupts an await inside the handler.
        let registration = tokio::sync::OnceCell::new();
        tokio::select! {
            _ = auth.expired(&state) => (),
            _ = handle_terminal_socket(socket, &state, &auth, host_id, (cols, rows), query.resumable, &registration) => ()
        }
        if let Some(id) = registration.get() {
            state.terminal_links.remove(id).await;
            state.collab_terminals.unregister(id).await;
        }
    })
}

async fn send_ws_error(socket: &mut WebSocket, err: AppError) {
    let payload = json!({
        "type": "error",
        "code": err.code(),
        "error": match &err {
            AppError::Internal(_)=>"Internal server error".to_owned(),
            _=>crate::ai::redactor::redact_sensitive(&err.to_string()),
        },
        "details": err.details(),
    });
    let _ = socket.send(Message::Text(payload.to_string().into())).await;
    let _ = socket.close().await;
}

async fn handle_terminal_socket(
    mut socket: WebSocket,
    state: &AppState,
    auth: &UnlockedAuth,
    host_id: String,
    (cols, rows): (u32, u32),
    resumable: bool,
    registration: &tokio::sync::OnceCell<String>,
) {
    let owner = auth.session.identity.username.clone();
    let host_name = state
        .db
        .get_host(host_id.clone())
        .await
        .ok()
        .flatten()
        .map(|h| h.name)
        .unwrap_or_else(|| host_id.clone());

    let session = match state
        .ssh_pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await
    {
        Ok(s) => s,
        Err(err) => {
            send_ws_error(&mut socket, err).await;
            return;
        }
    };

    let (channel, _lease) = match session.open_pty(cols, rows, "xterm-256color").await {
        Ok(pair) => pair,
        Err(err) => {
            send_ws_error(&mut socket, err).await;
            return;
        }
    };

    let (ai_input_tx, mut ai_input_rx) = tokio::sync::mpsc::channel::<Bytes>(64);
    let terminal_id = state
        .collab_terminals
        .register_with_input(&owner, &host_id, &host_name, Some(ai_input_tx))
        .await;

    let _ = registration.set(terminal_id.clone());
    let (attach_tx, mut attach_rx) = tokio::sync::mpsc::channel(1);
    let resumable = resumable && state.terminal_links
        .register(&terminal_id, auth, &host_id, attach_tx).await;
    let mut ready_msg = json!({
        "resumable": resumable, "resumed": false, "offset": 0,
        "type": "ready",
        "terminal_id": terminal_id,
        "shared": false,
        "control_enabled": false,
        "host_id": session.host_id,
        "hostname": session.hostname,
        "port": session.port,
        "algorithm": session.algorithm,
        "fingerprint": session.fingerprint,
        "active_channels": session.active_channels(),
    });
    let mut browser = link::Browser::new(socket);
    browser.send(Message::Text(ready_msg.to_string().into())).await;
    if browser.socket.is_none() {
        return;
    }
    let (mut ch_read, ch_write) = channel.split();
    let mut replay = link::Replay::default();
    let mut heartbeat = interval_at(Instant::now() + link::HEARTBEAT, link::HEARTBEAT);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut deadline = None;
    let mut exit_code: Option<u32> = None;

    loop {
        if browser.socket.is_none() && deadline.is_none() {
            if !resumable || !state.collab_terminals.set_attached(&terminal_id, false).await {
                break;
            }
            deadline = Some(Instant::now() + link::GRACE);
            while ai_input_rx.try_recv().is_ok() {}
        }
        tokio::select! {
            _ = sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => break,
            _ = heartbeat.tick(), if browser.socket.is_some() => browser.heartbeat().await,
            next = attach_rx.recv(), if resumable => {
                let Some(next) = next else { break };
                let Some((offset, output)) = replay.since(next.offset) else {
                    link::gone(next.socket).await;
                    continue;
                };
                // A half-open socket may not have noticed the loss yet.
                // Drop it and its pending AI input before accepting a replacement.
                if !auth.session.identity.unlocked(state).await ||
                    !state.collab_terminals.set_attached(&terminal_id, true).await {
                    break;
                }
                while ai_input_rx.try_recv().is_ok() {}
                browser = link::Browser::new(next.socket);
                deadline = None;
                heartbeat.reset();
                ready_msg["resumed"] = json!(true);
                ready_msg["offset"] = json!(offset);
                ready_msg["truncated"] = json!(offset != next.offset);
                browser.send(Message::Text(ready_msg.to_string().into())).await;
                if !output.is_empty() {
                    browser.send(Message::Binary(output)).await;
                }
                if ch_write.window_change(next.cols, next.rows, 0, 0).await.is_err() {
                    break;
                }
            }
            ai_bytes = ai_input_rx.recv() => {
                let Some(bytes) = ai_bytes else { break };
                if browser.socket.is_some() {
                    if state.vault.ensure_unlocked().await.is_err() { break; }
                    if ch_write.data_bytes(bytes).await.is_err() {
                        break;
                    }
                }
            }
            ssh_msg = ch_read.wait() => {
                let stderr = matches!(ssh_msg, Some(ChannelMsg::ExtendedData { .. }));
                match ssh_msg {
                    Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => {
                        state.collab_terminals.record_stream(&terminal_id, &data, stderr).await;
                        if resumable {
                            replay.append(&data);
                        }
                        if browser.socket.is_some() {
                            browser.send(Message::Binary(Bytes::copy_from_slice(&data))).await;
                        }
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        exit_code = Some(exit_status);
                    }
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                        let msg = json!({
                            "type": "exit",
                            "exit_code": exit_code,
                        });
                        browser.send(Message::Text(msg.to_string().into())).await;
                        break;
                    }
                    _ => {}
                }
            }
            ws_msg = browser.recv(), if browser.socket.is_some() => {
                match ws_msg {
                    Some(Ok(Message::Binary(bytes))) => {
                        if state.vault.record_activity().await.is_err() { break; }
                        if ch_write.data_bytes(bytes).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if state.vault.ensure_unlocked().await.is_err() { break; }
                        match serde_json::from_str::<ClientWsMessage>(&text) {
                            Ok(ClientWsMessage::Input { data }) => {
                                if state.vault.record_activity().await.is_err() { break; }
                                if ch_write.data_bytes(Bytes::from(data.into_bytes())).await.is_err() {
                                    break;
                                }
                            }
                            Ok(ClientWsMessage::Resize { cols, rows }) => {
                                let c = cols.clamp(10, 500);
                                let r = rows.clamp(4, 200);
                                let _ = ch_write.window_change(c, r, 0, 0).await;
                            }
                            Ok(ClientWsMessage::Share { enabled }) => {
                                if let Ok(meta) = state.collab_terminals.set_shared(&owner, &terminal_id, enabled).await {
                                    let _ = state
                                        .db
                                        .insert_audit_log(NewAuditLog {
                                            category: "ai_collab_terminal".to_string(),
                                            host_id: Some(meta.host_id.clone()),
                                            host_name: Some(meta.host_name.clone()),
                                            action: if enabled { "share_enabled".into() } else { "share_disabled".into() },
                                            summary: format!(
                                                "User '{owner}' {} read-only terminal sharing on '{}'",
                                                if enabled { "enabled" } else { "disabled" },
                                                meta.host_name
                                            ),
                                            status: "ok".into(),
                                            details_json: json!({"terminal_id": meta.terminal_id, "shared": enabled}).to_string(),
                                        })
                                        .await;
                                    let ack = json!({
                                        "type": "share_state",
                                        "terminal_id": meta.terminal_id,
                                        "shared": meta.shared,
                                        "control_enabled": meta.control_enabled,
                                    });
                                    browser.send(Message::Text(ack.to_string().into())).await;
                                }
                            }
                            Ok(ClientWsMessage::AiControl { enabled }) => {
                                if let Ok(meta) = state.collab_terminals.set_control(&owner, &terminal_id, enabled).await {
                                    let _ = state
                                        .db
                                        .insert_audit_log(NewAuditLog {
                                            category: "ai_collab_terminal".to_string(),
                                            host_id: Some(meta.host_id.clone()),
                                            host_name: Some(meta.host_name.clone()),
                                            action: if enabled { "ai_control_enabled".into() } else { "ai_control_disabled".into() },
                                            summary: format!(
                                                "User '{owner}' {} live AI terminal control on '{}'",
                                                if enabled { "enabled" } else { "disabled" },
                                                meta.host_name
                                            ),
                                            status: "ok".into(),
                                            details_json: json!({"terminal_id": meta.terminal_id, "control_enabled": enabled}).to_string(),
                                        })
                                        .await;
                                    let ack = json!({
                                        "type": "control_state",
                                        "terminal_id": meta.terminal_id,
                                        "shared": meta.shared,
                                        "control_enabled": meta.control_enabled,
                                    });
                                    browser.send(Message::Text(ack.to_string().into())).await;
                                }
                            }
                            Ok(ClientWsMessage::Ping) => {
                                browser.send(Message::Text(r#"{"type":"pong"}"#.into())).await;
                            }
                            Err(_) => {
                                // Fallback: treat non-JSON text frame as raw terminal input.
                                if ch_write.data_bytes(Bytes::from(text.as_bytes().to_vec())).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        browser.send(Message::Pong(payload)).await;
                    }
                    Some(Ok(Message::Close(Some(frame)))) if frame.code == 4000 => break,
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        browser.socket = None;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                }
            }
        }
    }

    state.terminal_links.remove(&terminal_id).await;
    let _ = ch_write.eof().await;
    let _ = ch_write.close().await;
    browser.send(Message::Close(None)).await;
}
