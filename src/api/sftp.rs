use std::convert::Infallible;

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::{Stream, StreamExt};
use russh_sftp::protocol::OpenFlags;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio_util::io::ReaderStream;

use crate::error::{AppError, AppResult};
use crate::security::auth::UnlockedAuth;
use crate::sftp::{
    DEFAULT_TEXT_READ_LIMIT, MAX_UPLOAD_BYTES, SftpListResponse, SftpReadResponse, chmod_entry,
    create_dir, delete_entry, list_dir, map_sftp_error, read_text_file, rename_entry,
    transfer_entries_streaming, write_text_file,
};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct PathQuery {
    pub path: Option<String>,
}

#[derive(Deserialize)]
pub struct RequiredPathQuery {
    pub path: String,
}

#[derive(Deserialize)]
pub struct DeleteQuery {
    pub path: String,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Deserialize)]
pub struct WriteFileRequest {
    pub path: String,
    pub content: String,
}

#[derive(Deserialize)]
pub struct MkdirRequest {
    pub path: String,
}

#[derive(Deserialize)]
pub struct RenameRequest {
    pub from: String,
    pub to: String,
}

#[derive(Deserialize)]
pub struct ChmodRequest {
    pub path: String,
    pub mode: String,
}

#[derive(Serialize)]
pub struct UploadResponse {
    pub path: String,
    pub bytes_written: u64,
}

pub async fn sftp_list(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(host_id): Path<String>,
    Query(query): Query<PathQuery>,
) -> AppResult<Json<SftpListResponse>> {
    let ssh = state
        .ssh_pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await?;
    let res = list_dir(&ssh, query.path.as_deref()).await?;
    Ok(Json(res))
}

pub async fn sftp_read(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(host_id): Path<String>,
    Query(query): Query<RequiredPathQuery>,
) -> AppResult<Json<SftpReadResponse>> {
    let ssh = state
        .ssh_pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await?;
    let mut res = read_text_file(&ssh, &query.path, DEFAULT_TEXT_READ_LIMIT).await?;
    res.path = query.path;
    Ok(Json(res))
}

pub async fn sftp_write(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(host_id): Path<String>,
    Json(req): Json<WriteFileRequest>,
) -> AppResult<Json<UploadResponse>> {
    let ssh = state
        .ssh_pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await?;
    let bytes_written = write_text_file(&ssh, &req.path, &req.content).await?;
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
            category: "sftp_write".to_string(),
            host_id: Some(host_id),
            host_name,
            action: "sftp_write".to_string(),
            summary: format!("Saved remote file {} ({bytes_written} bytes)", req.path),
            status: "ok".to_string(),
            details_json: serde_json::json!({ "path": req.path, "bytes": bytes_written })
                .to_string(),
        })
        .await;
    Ok(Json(UploadResponse {
        path: req.path,
        bytes_written,
    }))
}

pub async fn sftp_download(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(host_id): Path<String>,
    Query(query): Query<RequiredPathQuery>,
) -> AppResult<Response> {
    let path = query.path.trim();
    if path.is_empty() || path.contains('\0') {
        return Err(AppError::BadRequest("Invalid file path".to_string()));
    }

    let ssh = state
        .ssh_pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await?;
    let sftp = ssh.sftp_session().await?;

    let meta = sftp
        .metadata(path)
        .await
        .map_err(|e| map_sftp_error("stat", e))?;
    if meta.is_dir() {
        return Err(AppError::BadRequest(
            "Cannot download a directory directly".to_string(),
        ));
    }

    let file = sftp
        .open(path)
        .await
        .map_err(|e| map_sftp_error("open", e))?;

    let filename = path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("download.bin")
        .replace(['"', '\\', '\r', '\n'], "_");

    let stream = ReaderStream::with_capacity(file, 64 * 1024);
    let body = Body::from_stream(stream);

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        );

    if let Some(size) = meta.size {
        builder = builder.header(header::CONTENT_LENGTH, size.to_string());
    }

    builder
        .body(body)
        .map_err(|e| AppError::Internal(format!("response build error: {e}")))
}

pub async fn sftp_upload(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(host_id): Path<String>,
    Query(query): Query<RequiredPathQuery>,
    body: Body,
) -> AppResult<Json<UploadResponse>> {
    let path = query.path.trim().to_string();
    if path.is_empty() || path.contains('\0') {
        return Err(AppError::BadRequest("Invalid target path".to_string()));
    }

    let ssh = state
        .ssh_pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await?;
    let sftp = ssh.sftp_session().await?;

    let mut remote_file = sftp
        .open_with_flags(
            path.as_str(),
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await
        .map_err(|e| map_sftp_error("create upload file", e))?;

    let mut stream = body.into_data_stream();
    let mut written: u64 = 0;

    while let Some(next_chunk) = stream.next().await {
        let chunk = next_chunk
            .map_err(|e| AppError::BadRequest(format!("Upload body stream error: {e}")))?;
        written += chunk.len() as u64;
        if written > MAX_UPLOAD_BYTES {
            let _ = remote_file.shutdown().await;
            return Err(AppError::BadRequest(format!(
                "Upload exceeds maximum limit of {} MiB",
                MAX_UPLOAD_BYTES / (1024 * 1024)
            )));
        }
        remote_file
            .write_all(&chunk)
            .await
            .map_err(|e| AppError::Ssh(format!("SFTP streaming write failed: {e}")))?;
    }

    remote_file
        .flush()
        .await
        .map_err(|e| AppError::Ssh(format!("SFTP flush failed: {e}")))?;
    remote_file
        .shutdown()
        .await
        .map_err(|e| AppError::Ssh(format!("SFTP close failed: {e}")))?;

    Ok(Json(UploadResponse {
        path,
        bytes_written: written,
    }))
}

pub async fn sftp_mkdir(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(host_id): Path<String>,
    Json(req): Json<MkdirRequest>,
) -> AppResult<StatusCode> {
    let ssh = state
        .ssh_pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await?;
    create_dir(&ssh, &req.path).await?;
    Ok(StatusCode::CREATED)
}

pub async fn sftp_rename(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(host_id): Path<String>,
    Json(req): Json<RenameRequest>,
) -> AppResult<StatusCode> {
    let ssh = state
        .ssh_pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await?;
    rename_entry(&ssh, &req.from, &req.to).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn sftp_chmod(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(host_id): Path<String>,
    Json(req): Json<ChmodRequest>,
) -> AppResult<impl IntoResponse> {
    let ssh = state
        .ssh_pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await?;
    let normalized = chmod_entry(&ssh, &req.path, &req.mode).await?;
    Ok(Json(serde_json::json!({
        "path": req.path,
        "mode": normalized,
    })))
}

pub async fn sftp_delete(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(host_id): Path<String>,
    Query(query): Query<DeleteQuery>,
) -> AppResult<StatusCode> {
    let ssh = state
        .ssh_pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await?;
    delete_entry(&ssh, &query.path, query.recursive).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct SftpTransferRequest {
    pub source_host_id: String,
    pub source_paths: Vec<String>,
    pub dest_host_id: String,
    pub dest_dir: String,
}

/// Streams files or directories directly from one remote server to another over pooled SFTP
/// sessions, reporting real-time SSE progress events.
pub async fn sftp_transfer(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Json(req): Json<SftpTransferRequest>,
) -> AppResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    if req.source_paths.is_empty() {
        return Err(AppError::BadRequest(
            "Select at least one file or folder to transfer".to_string(),
        ));
    }
    if req.dest_dir.trim().is_empty() {
        return Err(AppError::BadRequest(
            "Destination directory is required".to_string(),
        ));
    }

    let pool = crate::ssh::SshPool::new();
    let src_ssh = pool
        .get_or_connect(&req.source_host_id, &state.db, &state.vault)
        .await?;
    let dst_ssh = if req.dest_host_id == req.source_host_id {
        src_ssh.clone()
    } else {
        pool.get_or_connect(&req.dest_host_id, &state.db, &state.vault)
            .await?
    };

    let src_host_name = state
        .db
        .get_host(req.source_host_id.clone())
        .await
        .ok()
        .flatten()
        .map(|h| h.name)
        .unwrap_or_else(|| req.source_host_id.clone());
    let dst_host_name = state
        .db
        .get_host(req.dest_host_id.clone())
        .await
        .ok()
        .flatten()
        .map(|h| h.name)
        .unwrap_or_else(|| req.dest_host_id.clone());

    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(64);

    let job = super::ops::start(
        &state,
        "sftp.transfer".into(),
        format!("{src_host_name} → {dst_host_name}"),
        _auth.session.identity.username,
    )
    .await?;
    tokio::spawn(async move {
        let progress_tx = tx.clone();
        let outcome = transfer_entries_streaming(
            &src_ssh,
            &dst_ssh,
            &req.source_paths,
            &req.dest_dir,
            move |p| {
                let payload = json!({
                    "type": "progress",
                    "current_file": p.current_file,
                    "files_done": p.files_done,
                    "dirs_created": p.dirs_created,
                    "bytes_transferred": p.bytes_transferred,
                })
                .to_string();
                let _ = progress_tx.try_send(Ok(Event::default().data(payload)));
            },
        )
        .await;

        pool.disconnect_all().await;
        let report = match &outcome {
            Ok(summary) => format!(
                "{} files · {} bytes",
                summary.files_transferred, summary.bytes_transferred
            ),
            Err(e) => e.code().to_owned(),
        };
        let _ = super::ops::finish(&state, job, outcome.is_ok(), report).await;
        match outcome {
            Ok(summary) => {
                let _ = state
                    .db
                    .insert_audit_log(crate::db::models::NewAuditLog {
                        category: "sftp_transfer".to_string(),
                        host_id: Some(req.dest_host_id.clone()),
                        host_name: Some(dst_host_name.clone()),
                        action: "sftp_cross_host_transfer".to_string(),
                        summary: format!(
                            "Transferred {} file(s) ({} bytes) from {} to {}:{}",
                            summary.files_transferred,
                            summary.bytes_transferred,
                            src_host_name,
                            dst_host_name,
                            req.dest_dir
                        ),
                        status: "ok".to_string(),
                        details_json: json!({
                            "source_host": src_host_name,
                            "dest_host": dst_host_name,
                            "source_paths": req.source_paths,
                            "dest_dir": req.dest_dir,
                            "files_transferred": summary.files_transferred,
                            "dirs_created": summary.dirs_created,
                            "bytes_transferred": summary.bytes_transferred,
                        })
                        .to_string(),
                    })
                    .await;

                let _ = tx
                    .send(Ok(Event::default().data(
                        json!({
                            "type": "done",
                            "files_transferred": summary.files_transferred,
                            "dirs_created": summary.dirs_created,
                            "bytes_transferred": summary.bytes_transferred,
                        })
                        .to_string(),
                    )))
                    .await;
            }
            Err(err) => {
                let _ = tx
                    .send(Ok(Event::default().data(
                        json!({
                            "type": "error",
                            "error": err.to_string(),
                        })
                        .to_string(),
                    )))
                    .await;
            }
        }
    });

    let stream = futures_util::stream::unfold(rx, |mut receiver| async move {
        receiver.recv().await.map(|item| (item, receiver))
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}
