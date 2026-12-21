use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::{Value, json};
use thiserror::Error;

pub type AppResult<T> = Result<T, AppError>;

#[derive(Debug, Clone, Serialize)]
pub struct HostKeyMismatchInfo {
    pub host_id: String,
    pub hostname: String,
    pub port: u16,
    pub expected_algorithm: String,
    pub expected_fingerprint: String,
    pub presented_algorithm: String,
    pub presented_fingerprint: String,
}

#[derive(Debug, Error)]
pub enum AppError {
    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    #[error("Vault is locked. Sign in again.")]
    VaultLocked,

    #[error("Vault has not been initialized yet")]
    VaultNotInitialized,

    #[error("Vault is already initialized")]
    VaultAlreadyInitialized,

    #[error("Bad request: {0}")]
    BadRequest(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error(
        "SSH host key mismatch for {}:{} (expected {}, got {})",
        .0.hostname, .0.port, .0.expected_fingerprint, .0.presented_fingerprint
    )]
    HostKeyMismatch(Box<HostKeyMismatchInfo>),

    #[error("SSH error: {0}")]
    Ssh(String),

    #[error("{0}")]
    Upstream(String),

    #[error("Internal server error: {0}")]
    Internal(String),

    #[error("{message}")]
    Structured {
        status: StatusCode,
        code: String,
        message: String,
        details: Value,
    },
}

impl AppError {
    pub fn host_key_mismatch(info: HostKeyMismatchInfo) -> Self {
        Self::HostKeyMismatch(Box::new(info))
    }

    pub fn code(&self) -> &str {
        match self {
            Self::Unauthorized(_) => "UNAUTHORIZED",
            Self::VaultLocked => "VAULT_LOCKED",
            Self::VaultNotInitialized => "VAULT_NOT_INITIALIZED",
            Self::VaultAlreadyInitialized => "VAULT_ALREADY_INITIALIZED",
            Self::BadRequest(_) => "BAD_REQUEST",
            Self::NotFound(_) => "NOT_FOUND",
            Self::Conflict(_) => "CONFLICT",
            Self::HostKeyMismatch { .. } => "HOST_KEY_MISMATCH",
            Self::Ssh(_) => "SSH_ERROR",
            Self::Upstream(_) => "UPSTREAM_ERROR",
            Self::Internal(_) => "INTERNAL_ERROR",
            Self::Structured { code, .. } => code.as_str(),
        }
    }

    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::VaultLocked => StatusCode::LOCKED,
            Self::VaultNotInitialized => StatusCode::PRECONDITION_REQUIRED,
            Self::VaultAlreadyInitialized | Self::Conflict(_) | Self::HostKeyMismatch { .. } => {
                StatusCode::CONFLICT
            }
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Ssh(_) | Self::Upstream(_) => StatusCode::BAD_GATEWAY,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Structured { status, .. } => *status,
        }
    }

    pub fn details(&self) -> Option<Value> {
        match self {
            Self::HostKeyMismatch(info) => Some(json!({
                "host_id": info.host_id,
                "hostname": info.hostname,
                "port": info.port,
                "expected_algorithm": info.expected_algorithm,
                "expected_fingerprint": info.expected_fingerprint,
                "presented_algorithm": info.presented_algorithm,
                "presented_fingerprint": info.presented_fingerprint,
            })),
            Self::Structured { details, .. } => Some(details.clone()),
            _ => None,
        }
    }
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    http_status: u16,
    code: &'a str,
    error_code: &'a str,
    execution_status: &'static str,
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_error: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<Value>,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let code = self.code().to_string();
        let details = self.details();
        let upstream_status = details
            .as_ref()
            .and_then(|d| d.get("upstream_status"))
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok());
        let upstream_error = details
            .as_ref()
            .and_then(|d| d.get("upstream_error"))
            .filter(|v| !v.is_null())
            .cloned();
        let request_id = details
            .as_ref()
            .and_then(|d| d.get("request_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let message = match &self {
            Self::Internal(inner) => {
                tracing::error!(error = %inner, "internal server error");
                "Internal server error".to_string()
            }
            other => other.to_string(),
        };

        (
            status,
            Json(ErrorBody {
                http_status: status.as_u16(),
                code: &code,
                error_code: &code,
                execution_status: "failed",
                error: message,
                upstream_status,
                upstream_error,
                request_id,
                details,
            }),
        )
            .into_response()
    }
}

impl From<rusqlite::Error> for AppError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Internal(format!("database error: {err}"))
    }
}

impl From<serde_json::Error> for AppError {
    fn from(err: serde_json::Error) -> Self {
        Self::BadRequest(format!("invalid json: {err}"))
    }
}
