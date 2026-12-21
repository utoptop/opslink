use axum::Json;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::response::Response;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use russh::ChannelMsg;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::db::models::NewAuditLog;
use crate::error::{AppError, AppResult};
use crate::security::auth::UnlockedAuth;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct TerminalQuery {
    pub cols: Option<u32>,
    pub rows: Option<u32>,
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
    let owner = auth.session.identity.username.clone();

    ws.max_message_size(1024*1024).on_upgrade(move |socket| async move {
        // Cancel blocked SSH/socket I/O on expiry and remove the shared tab
        // even when cancellation interrupts an await inside the handler.
        let registration=tokio::sync::OnceCell::new();
        tokio::select! {
            _ = auth.expired(&state) => (),
            _ = handle_terminal_socket(socket, state.clone(), owner, host_id, cols, rows,&registration) => ()
        }
        if let Some(id)=registration.get(){state.collab_terminals.unregister(id).await;}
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
    state: AppState,
    owner: String,
    host_id: String,
    cols: u32,
    rows: u32,
    registration: &tokio::sync::OnceCell<String>,
) {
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
    let ready_msg = json!({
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
    if socket
        .send(Message::Text(ready_msg.to_string().into()))
        .await
        .is_err()
    {
        state.collab_terminals.unregister(&terminal_id).await;
        let _ = channel.close().await;
        return;
    }

    let (mut ch_read, ch_write) = channel.split();
    let (mut ws_tx, mut ws_rx) = socket.split();

    let mut exit_code: Option<u32> = None;

    loop {
        tokio::select! {
            ai_bytes = ai_input_rx.recv() => {
                if let Some(bytes) = ai_bytes {
                    if state.vault.ensure_unlocked().await.is_err() { break; }
                    if ch_write.data_bytes(bytes).await.is_err() {
                        break;
                    }
                }
            }
            ssh_msg = ch_read.wait() => {
                match ssh_msg {
                    Some(ChannelMsg::Data { data }) => {
                        state.collab_terminals.record_output(&terminal_id, &data).await;
                        if ws_tx.send(Message::Binary(Bytes::copy_from_slice(&data))).await.is_err() {
                            break;
                        }
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        state.collab_terminals.record_stream(&terminal_id, &data,true).await;
                        if ws_tx.send(Message::Binary(Bytes::copy_from_slice(&data))).await.is_err() {
                            break;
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
                        let _ = ws_tx.send(Message::Text(msg.to_string().into())).await;
                        break;
                    }
                    _ => {}
                }
            }
            ws_msg = ws_rx.next() => {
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
                                    let _ = ws_tx.send(Message::Text(ack.to_string().into())).await;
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
                                    let _ = ws_tx.send(Message::Text(ack.to_string().into())).await;
                                }
                            }
                            Ok(ClientWsMessage::Ping) => {
                                let _ = ws_tx.send(Message::Text(r#"{"type":"pong"}"#.into())).await;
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
                        let _ = ws_tx.send(Message::Pong(payload)).await;
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        break;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                }
            }
        }
    }

    state.collab_terminals.unregister(&terminal_id).await;
    let _ = ch_write.eof().await;
    let _ = ch_write.close().await;
    let _ = ws_tx.close().await;
}
