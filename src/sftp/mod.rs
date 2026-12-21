use std::cmp::Ordering;
use std::future::Future;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, FileType, OpenFlags, StatusCode};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{AppError, AppResult};
use crate::ssh::ManagedSshSession;

pub const DEFAULT_TEXT_READ_LIMIT: usize = 2 * 1024 * 1024; // 2 MiB for online editor
pub const MAX_UPLOAD_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB streaming cap
const MAX_RECURSIVE_DELETE_DEPTH: usize = 16;

#[derive(Debug, Clone, Serialize)]
pub struct SftpEntry {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub permissions: u32,
    pub permissions_octal: String,
    pub permissions_rwx: String,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub modified_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SftpListResponse {
    pub cwd: String,
    pub entries: Vec<SftpEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SftpReadResponse {
    pub path: String,
    pub content: String,
    pub size: u64,
    pub permissions_octal: String,
    pub modified_at: Option<String>,
}

pub fn map_sftp_error(op: &str, err: SftpError) -> AppError {
    match &err {
        SftpError::Status(status) => match status.status_code {
            StatusCode::NoSuchFile => {
                AppError::NotFound(format!("SFTP {op}: path not found ({})", status.error_message))
            }
            StatusCode::PermissionDenied => AppError::BadRequest(format!(
                "SFTP {op}: permission denied ({})",
                status.error_message
            )),
            _ => AppError::Ssh(format!("SFTP {op} failed: {err}")),
        },
        _ => AppError::Ssh(format!("SFTP {op} failed: {err}")),
    }
}

fn is_transport_error(err: &SftpError) -> bool {
    !matches!(err, SftpError::Status(_))
}

/// Runs an SFTP operation against the host's reused SFTP session, transparently reopening
/// the SFTP subsystem once if the underlying channel was closed.
pub async fn run_sftp<F, Fut, T>(
    ssh: &ManagedSshSession,
    op_name: &'static str,
    f: F,
) -> AppResult<T>
where
    F: Fn(Arc<SftpSession>) -> Fut,
    Fut: Future<Output = Result<T, SftpError>>,
{
    let sftp = ssh.sftp_session().await?;
    match f(sftp).await {
        Ok(val) => Ok(val),
        Err(err) if is_transport_error(&err) => {
            tracing::warn!(host_id = %ssh.host_id, op = op_name, error = %err, "SFTP channel error; resetting pooled SFTP session and retrying once");
            ssh.reset_sftp_session().await;
            let fresh = ssh.sftp_session().await?;
            f(fresh).await.map_err(|e| map_sftp_error(op_name, e))
        }
        Err(err) => Err(map_sftp_error(op_name, err)),
    }
}

pub fn format_permissions_octal(perms: u32) -> String {
    format!("{:04o}", perms & 0o7777)
}

pub fn format_permissions_rwx(file_type: FileType, perms: u32) -> String {
    let lead = match file_type {
        FileType::Dir => 'd',
        FileType::Symlink => 'l',
        FileType::File => '-',
        FileType::Other => '?',
    };
    let bit = |mask: u32, ch: char| if (perms & mask) != 0 { ch } else { '-' };
    let mut s = String::with_capacity(10);
    s.push(lead);
    s.push(bit(0o400, 'r'));
    s.push(bit(0o200, 'w'));
    s.push(bit(0o100, 'x'));
    s.push(bit(0o040, 'r'));
    s.push(bit(0o020, 'w'));
    s.push(bit(0o010, 'x'));
    s.push(bit(0o004, 'r'));
    s.push(bit(0o002, 'w'));
    s.push(bit(0o001, 'x'));
    s
}

fn format_mtime(mtime: Option<u32>) -> Option<String> {
    mtime.and_then(|ts| DateTime::<Utc>::from_timestamp(i64::from(ts), 0).map(|dt| dt.to_rfc3339()))
}

fn join_posix(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn validate_path(path: &str) -> AppResult<&str> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("Path is required".to_string()));
    }
    if trimmed.contains('\0') {
        return Err(AppError::BadRequest("Invalid NUL byte in path".to_string()));
    }
    Ok(trimmed)
}

pub async fn list_dir(ssh: &ManagedSshSession, raw_path: Option<&str>) -> AppResult<SftpListResponse> {
    let requested = raw_path.unwrap_or(".").trim().to_string();
    let target = if requested.is_empty() {
        ".".to_string()
    } else {
        requested
    };

    run_sftp(ssh, "list_dir", move |sftp| {
        let target = target.clone();
        async move {
            let resolved = sftp
                .canonicalize(target.as_str())
                .await
                .unwrap_or_else(|_| target.clone());
            let read_dir = sftp.read_dir(resolved.as_str()).await?;
            let mut entries = Vec::new();

            for entry in read_dir {
                let name = entry.file_name();
                if name == "." || name == ".." {
                    continue;
                }
                let meta = entry.metadata();
                let ftype = meta.file_type();
                let kind = match ftype {
                    FileType::Dir => "dir",
                    FileType::File => "file",
                    FileType::Symlink => "symlink",
                    FileType::Other => "other",
                }
                .to_string();
                let perms = meta.permissions.unwrap_or(0);
                let full_path = join_posix(&resolved, &name);

                entries.push(SftpEntry {
                    name,
                    path: full_path,
                    kind,
                    size: meta.size.unwrap_or(0),
                    permissions: perms & 0o7777,
                    permissions_octal: format_permissions_octal(perms),
                    permissions_rwx: format_permissions_rwx(ftype, perms),
                    uid: meta.uid,
                    gid: meta.gid,
                    modified_at: format_mtime(meta.mtime),
                });
            }

            entries.sort_by(|a, b| {
                let a_dir = a.kind == "dir";
                let b_dir = b.kind == "dir";
                match (a_dir, b_dir) {
                    (true, false) => Ordering::Less,
                    (false, true) => Ordering::Greater,
                    _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                }
            });

            Ok(SftpListResponse {
                cwd: resolved,
                entries,
            })
        }
    })
    .await
}

pub async fn read_text_file(
    ssh: &ManagedSshSession,
    path: &str,
    max_bytes: usize,
) -> AppResult<SftpReadResponse> {
    let path = validate_path(path)?.to_string();

    let (meta, raw_bytes) = run_sftp(ssh, "read_text_file", move |sftp| {
        let path = path.clone();
        async move {
            let meta = sftp.metadata(path.as_str()).await?;
            if meta.is_dir() {
                return Err(SftpError::Status(russh_sftp::protocol::Status {
                    id: 0,
                    status_code: StatusCode::Failure,
                    error_message: "Cannot open directory as text file".to_string(),
                    language_tag: "en".to_string(),
                }));
            }
            let size = meta.size.unwrap_or(0);
            if size > max_bytes as u64 {
                return Err(SftpError::Status(russh_sftp::protocol::Status {
                    id: 0,
                    status_code: StatusCode::Failure,
                    error_message: format!(
                        "File size ({size} bytes) exceeds text read limit ({max_bytes} bytes)"
                    ),
                    language_tag: "en".to_string(),
                }));
            }

            let mut file = sftp.open(path.as_str()).await?;
            let mut buf = Vec::with_capacity(size.min(max_bytes as u64) as usize);
            let mut chunk = [0u8; 32 * 1024];
            loop {
                let n = file.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                if buf.len() + n > max_bytes {
                    return Err(SftpError::Status(russh_sftp::protocol::Status {
                        id: 0,
                        status_code: StatusCode::Failure,
                        error_message: format!("File exceeded read limit of {max_bytes} bytes"),
                        language_tag: "en".to_string(),
                    }));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Ok((meta, buf))
        }
    })
    .await?;

    if raw_bytes.contains(&0) {
        return Err(AppError::BadRequest(
            "Binary file detected; use Download instead of the online text editor".to_string(),
        ));
    }

    let content = String::from_utf8(raw_bytes).map_err(|_| {
        AppError::BadRequest(
            "File is not valid UTF-8 text; use Download instead of the online text editor"
                .to_string(),
        )
    })?;

    let size = content.len() as u64;
    let perms = meta.permissions.unwrap_or(0o644);
    Ok(SftpReadResponse {
        path: validate_path(&meta.user.unwrap_or_default())
            .ok()
            .map(str::to_string)
            .unwrap_or_default(),
        content,
        size,
        permissions_octal: format_permissions_octal(perms),
        modified_at: format_mtime(meta.mtime),
    })
}

pub async fn write_text_file(
    ssh: &ManagedSshSession,
    path: &str,
    content: &str,
) -> AppResult<u64> {
    let path = validate_path(path)?.to_string();
    let bytes = content.as_bytes().to_vec();
    let total = bytes.len() as u64;

    run_sftp(ssh, "write_text_file", move |sftp| {
        let path = path.clone();
        let bytes = bytes.clone();
        async move {
            let mut file = sftp
                .open_with_flags(
                    path.as_str(),
                    OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                )
                .await?;
            file.write_all(&bytes).await?;
            file.flush().await?;
            file.shutdown().await?;
            Ok(())
        }
    })
    .await?;

    Ok(total)
}

pub async fn create_dir(ssh: &ManagedSshSession, path: &str) -> AppResult<()> {
    let path = validate_path(path)?.to_string();
    run_sftp(ssh, "mkdir", move |sftp| {
        let path = path.clone();
        async move { sftp.create_dir(path.as_str()).await }
    })
    .await
}

pub async fn rename_entry(ssh: &ManagedSshSession, from: &str, to: &str) -> AppResult<()> {
    let from = validate_path(from)?.to_string();
    let to = validate_path(to)?.to_string();
    run_sftp(ssh, "rename", move |sftp| {
        let from = from.clone();
        let to = to.clone();
        async move { sftp.rename(from.as_str(), to.as_str()).await }
    })
    .await
}

pub async fn chmod_entry(ssh: &ManagedSshSession, path: &str, mode_str: &str) -> AppResult<String> {
    let path = validate_path(path)?.to_string();
    let cleaned = mode_str.trim().trim_start_matches("0o").trim_start_matches("0O");
    let mode = u32::from_str_radix(cleaned, 8).map_err(|_| {
        AppError::BadRequest(format!(
            "Invalid octal permission mode '{mode_str}' (expected e.g. 644 or 0755)"
        ))
    })?;
    if mode > 0o7777 {
        return Err(AppError::BadRequest(
            "Permission mode out of range (max 7777)".to_string(),
        ));
    }

    run_sftp(ssh, "chmod", move |sftp| {
        let path = path.clone();
        async move {
            let attrs = FileAttributes {
                permissions: Some(mode),
                ..Default::default()
            };
            sftp.set_metadata(path.as_str(), attrs).await
        }
    })
    .await?;

    Ok(format_permissions_octal(mode))
}

pub async fn delete_entry(ssh: &ManagedSshSession, path: &str, recursive: bool) -> AppResult<()> {
    let path = validate_path(path)?.to_string();
    if path == "/" {
        return Err(AppError::BadRequest(
            "Refusing to delete root directory '/'".to_string(),
        ));
    }

    run_sftp(ssh, "delete", move |sftp| {
        let path = path.clone();
        async move { delete_inner(&sftp, &path, recursive, 0).await }
    })
    .await
}

async fn delete_inner(
    sftp: &SftpSession,
    path: &str,
    recursive: bool,
    depth: usize,
) -> Result<(), SftpError> {
    let meta = sftp.symlink_metadata(path).await?;
    if meta.is_dir() && !meta.is_symlink() {
        if recursive {
            if depth >= MAX_RECURSIVE_DELETE_DEPTH {
                return Err(SftpError::Status(russh_sftp::protocol::Status {
                    id: 0,
                    status_code: StatusCode::Failure,
                    error_message: "Recursive delete exceeded max directory depth".to_string(),
                    language_tag: "en".to_string(),
                }));
            }
            let entries: Vec<(String, bool)> = sftp
                .read_dir(path)
                .await?
                .filter_map(|e| {
                    let name = e.file_name();
                    if name == "." || name == ".." {
                        None
                    } else {
                        let m = e.metadata();
                        Some((join_posix(path, &name), m.is_dir() && !m.is_symlink()))
                    }
                })
                .collect();

            for (child_path, is_dir) in entries {
                if is_dir {
                    Box::pin(delete_inner(sftp, &child_path, true, depth + 1)).await?;
                } else {
                    sftp.remove_file(child_path.as_str()).await?;
                }
            }
        }
        sftp.remove_dir(path).await
    } else {
        sftp.remove_file(path).await
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TransferProgress {
    pub current_file: String,
    pub files_done: usize,
    pub dirs_created: usize,
    pub bytes_transferred: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TransferSummary {
    pub files_transferred: usize,
    pub dirs_created: usize,
    pub bytes_transferred: u64,
}

/// Streams files and directories directly between two (or the same) pooled `russh-sftp` sessions
/// using fixed 64 KiB chunk buffers without buffering full files in RAM or touching local disk.
pub async fn transfer_entries_streaming<F>(
    src_ssh: &ManagedSshSession,
    dst_ssh: &ManagedSshSession,
    source_paths: &[String],
    dest_dir: &str,
    mut on_progress: F,
) -> AppResult<TransferSummary>
where
    F: FnMut(TransferProgress),
{
    let dest_dir = validate_path(dest_dir)?;
    if source_paths.is_empty() {
        return Err(AppError::BadRequest(
            "At least one source path is required for SFTP transfer".to_string(),
        ));
    }

    let src_sftp = src_ssh.sftp_session().await?;
    let dst_sftp = if src_ssh.host_id == dst_ssh.host_id {
        Arc::clone(&src_sftp)
    } else {
        dst_ssh.sftp_session().await?
    };

    let dest_canonical = dst_sftp
        .canonicalize(dest_dir)
        .await
        .unwrap_or_else(|_| dest_dir.to_string());
    let dest_meta = dst_sftp
        .metadata(dest_canonical.as_str())
        .await
        .map_err(|e| map_sftp_error("stat destination directory", e))?;
    if !dest_meta.is_dir() {
        return Err(AppError::BadRequest(format!(
            "Destination '{dest_canonical}' is not a directory"
        )));
    }

    let mut summary = TransferSummary {
        files_transferred: 0,
        dirs_created: 0,
        bytes_transferred: 0,
    };

    for raw_src in source_paths {
        let src_valid = validate_path(raw_src)?;
        let src_canonical = src_sftp
            .canonicalize(src_valid)
            .await
            .unwrap_or_else(|_| src_valid.to_string());
        let base_name = src_canonical
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AppError::BadRequest(format!("Cannot transfer root path '{src_valid}'")))?;
        let target_path = join_posix(&dest_canonical, base_name);

        if src_ssh.host_id == dst_ssh.host_id
            && (target_path == src_canonical
                || target_path.starts_with(&format!("{}/", src_canonical.trim_end_matches('/'))))
        {
            return Err(AppError::BadRequest(format!(
                "Cannot transfer '{src_canonical}' into itself ('{target_path}')"
            )));
        }

        transfer_one_recursive(
            &src_sftp,
            &dst_sftp,
            &src_canonical,
            &target_path,
            0,
            &mut summary,
            &mut on_progress,
        )
        .await?;
    }

    Ok(summary)
}

async fn transfer_one_recursive<F>(
    src_sftp: &SftpSession,
    dst_sftp: &SftpSession,
    src_path: &str,
    dst_path: &str,
    depth: usize,
    summary: &mut TransferSummary,
    on_progress: &mut F,
) -> AppResult<()>
where
    F: FnMut(TransferProgress),
{
    if depth >= MAX_RECURSIVE_DELETE_DEPTH {
        return Err(AppError::BadRequest(
            "Directory transfer exceeded maximum recursion depth (16)".to_string(),
        ));
    }

    let meta = src_sftp
        .metadata(src_path)
        .await
        .map_err(|e| map_sftp_error("stat source", e))?;

    if meta.is_dir() {
        // Ensure destination directory exists (ignore failure if directory already exists).
        if let Err(err) = dst_sftp.create_dir(dst_path).await {
            let exists_dir = dst_sftp
                .metadata(dst_path)
                .await
                .map(|m| m.is_dir())
                .unwrap_or(false);
            if !exists_dir {
                return Err(map_sftp_error("mkdir destination", err));
            }
        } else {
            summary.dirs_created += 1;
        }

        let children: Vec<String> = src_sftp
            .read_dir(src_path)
            .await
            .map_err(|e| map_sftp_error("read source dir", e))?
            .filter_map(|entry| {
                let name = entry.file_name();
                if name == "." || name == ".." {
                    None
                } else {
                    Some(name)
                }
            })
            .collect();

        for name in children {
            let child_src = join_posix(src_path, &name);
            let child_dst = join_posix(dst_path, &name);
            Box::pin(transfer_one_recursive(
                src_sftp,
                dst_sftp,
                &child_src,
                &child_dst,
                depth + 1,
                summary,
                on_progress,
            ))
            .await?;
        }
        return Ok(());
    }

    // Stream regular file in 64 KiB chunks directly from source SFTP to destination SFTP.
    let mut reader = src_sftp
        .open(src_path)
        .await
        .map_err(|e| map_sftp_error("open source file", e))?;
    let mut writer = dst_sftp
        .open_with_flags(
            dst_path,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await
        .map_err(|e| map_sftp_error("create destination file", e))?;

    let mut buf = vec![0u8; 64 * 1024];
    let mut since_emit = 0u64;
    on_progress(TransferProgress {
        current_file: src_path.to_string(),
        files_done: summary.files_transferred,
        dirs_created: summary.dirs_created,
        bytes_transferred: summary.bytes_transferred,
    });

    loop {
        let n = reader
            .read(&mut buf)
            .await
            .map_err(|e| AppError::Ssh(format!("SFTP source read failed on {src_path}: {e}")))?;
        if n == 0 {
            break;
        }
        writer
            .write_all(&buf[..n])
            .await
            .map_err(|e| AppError::Ssh(format!("SFTP dest write failed on {dst_path}: {e}")))?;
        summary.bytes_transferred += n as u64;
        since_emit += n as u64;
        if since_emit >= 256 * 1024 {
            since_emit = 0;
            on_progress(TransferProgress {
                current_file: src_path.to_string(),
                files_done: summary.files_transferred,
                dirs_created: summary.dirs_created,
                bytes_transferred: summary.bytes_transferred,
            });
        }
    }

    writer
        .flush()
        .await
        .map_err(|e| AppError::Ssh(format!("SFTP dest flush failed on {dst_path}: {e}")))?;
    writer
        .shutdown()
        .await
        .map_err(|e| AppError::Ssh(format!("SFTP dest close failed on {dst_path}: {e}")))?;

    // Preserve POSIX mode bits if reported by source.
    if let Some(perms) = meta.permissions {
        let attrs = FileAttributes {
            permissions: Some(perms & 0o7777),
            ..Default::default()
        };
        let _ = dst_sftp.set_metadata(dst_path, attrs).await;
    }

    summary.files_transferred += 1;
    on_progress(TransferProgress {
        current_file: src_path.to_string(),
        files_done: summary.files_transferred,
        dirs_created: summary.dirs_created,
        bytes_transferred: summary.bytes_transferred,
    });
    Ok(())
}
