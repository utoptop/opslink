use std::time::Duration;

use russh::{Channel, client};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{AppError, AppResult};
use crate::ssh::{ChannelLease, ExecOutput, ManagedSshSession};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerAction {
    Start,
    Stop,
    Restart,
}

impl DockerAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}

/// Strictly validates Docker container ID or name to completely prevent shell injection.
pub fn validate_container_id(id: &str) -> AppResult<&str> {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(AppError::BadRequest(
            "Invalid container identifier length".to_string(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(AppError::BadRequest(
            "Container identifier cannot start with '-'".to_string(),
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err(AppError::BadRequest(
            "Container identifier contains disallowed characters".to_string(),
        ));
    }
    Ok(trimmed)
}

pub async fn inspect_container(ssh: &ManagedSshSession, container_id: &str) -> AppResult<Value> {
    let cid = validate_container_id(container_id)?;
    let cmd = format!("docker inspect {cid}");
    let out = ssh
        .exec_command(&cmd, Duration::from_secs(10), 1024 * 1024)
        .await?;

    if out.exit_code.unwrap_or(1) != 0 {
        return Err(AppError::Ssh("docker inspect failed".into()));
    }

    let mut parsed: Value = serde_json::from_str(&out.stdout)
        .map_err(|e| AppError::Ssh(format!("Failed to parse docker inspect JSON output: {e}")))?;
    sanitize_inspect(&mut parsed);
    Ok(parsed)
}

// Credentials can occur even without recognizable KEY=value labels in these fields.
fn sanitize_inspect(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(sanitize_inspect),
        Value::Object(fields) => {
            for (k, v) in fields {
                if matches!(
                    k.as_str(),
                    "Env"
                        | "Args"
                        | "Cmd"
                        | "Entrypoint"
                        | "Labels"
                        | "Healthcheck"
                        | "LogConfig"
                        | "Log"
                        | "Output"
                ) {
                    *v = Value::Null;
                } else {
                    sanitize_inspect(v)
                }
            }
        }
        Value::String(s) => *s = crate::ai::redactor::redact_sensitive(s),
        _ => (),
    }
}

#[test]
fn inspect_omits_credentials() {
    let mut v = serde_json::json!([{"Config":{"Env":["NEW=private-data"],"Cmd":["private-data"]},"Args":["private-data"],"Name":"demo"}]);
    sanitize_inspect(&mut v);
    assert!(!v.to_string().contains("private-data"));
    assert_eq!(v[0]["Name"], "demo");
}

pub async fn run_container_action(
    ssh: &ManagedSshSession,
    container_id: &str,
    action: DockerAction,
) -> AppResult<ExecOutput> {
    let cid = validate_container_id(container_id)?;
    let cmd = format!("docker {} {cid}", action.as_str());
    let out = ssh
        .exec_command(&cmd, Duration::from_secs(30), 64 * 1024)
        .await?;

    if out.exit_code.unwrap_or(1) != 0 {
        return Err(AppError::Ssh(format!(
            "docker {} {} failed",
            action.as_str(),
            cid
        )));
    }
    Ok(out)
}

pub async fn open_container_logs_stream(
    ssh: &ManagedSshSession,
    container_id: &str,
    tail: u32,
) -> AppResult<(Channel<client::Msg>, ChannelLease)> {
    let cid = validate_container_id(container_id)?;
    let tail_clamped = tail.clamp(10, 2000);
    let cmd = format!("docker logs -f --tail {tail_clamped} --timestamps {cid}");
    ssh.open_exec_stream(&cmd).await
}
