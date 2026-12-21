//! OpsLink AI Copilot 2.0 — Unified AI Gateway.
//!
//! Centralizes provider abstraction, model/capability/price registries, SSRF & LAN allowlist
//! protection, multimodal assets, async image generation, multi-scope atomic budgets,
//! smart model routing, MCP governance, prompt templates, and user preferences.

pub mod adapters;
pub mod assets;
pub mod budgets;
pub mod catalog;
pub mod images;
pub mod mcp;
pub mod prompts;
pub mod registry;
pub mod router;
pub mod ssrf;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::AppError;

/// Standard structured gateway error codes (Section 11 & Section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GatewayErrorCode {
    TaskBudgetExceeded,
    SessionBudgetExceeded,
    UserBudgetExceeded,
    GlobalBudgetExceeded,
    ProviderQuotaExceeded,
    ProviderRateLimited,
    ContextLengthExceeded,
    MaxAgentStepsExceeded,
    ModelNotAvailable,
    CapabilityNotSupported,
}

impl GatewayErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TaskBudgetExceeded => "TASK_BUDGET_EXCEEDED",
            Self::SessionBudgetExceeded => "SESSION_BUDGET_EXCEEDED",
            Self::UserBudgetExceeded => "USER_BUDGET_EXCEEDED",
            Self::GlobalBudgetExceeded => "GLOBAL_BUDGET_EXCEEDED",
            Self::ProviderQuotaExceeded => "PROVIDER_QUOTA_EXCEEDED",
            Self::ProviderRateLimited => "PROVIDER_RATE_LIMITED",
            Self::ContextLengthExceeded => "CONTEXT_LENGTH_EXCEEDED",
            Self::MaxAgentStepsExceeded => "MAX_AGENT_STEPS_EXCEEDED",
            Self::ModelNotAvailable => "MODEL_NOT_AVAILABLE",
            Self::CapabilityNotSupported => "CAPABILITY_NOT_SUPPORTED",
        }
    }
}

/// Rich actionable error details returned to API clients & SSE streams.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuredGatewayError {
    pub code: GatewayErrorCode,
    pub message: String,
    pub scope: Option<String>,
    pub metric: Option<String>,
    pub used: Option<f64>,
    pub limit: Option<f64>,
    pub remaining: Option<f64>,
    pub currency: Option<String>,
    pub resettable: bool,
    pub reset_at: Option<String>,
    pub settings_path: String,
    pub admin_hint: String,
}

impl StructuredGatewayError {
    pub fn capability_not_supported(model: &str, capability: &str) -> Self {
        Self {
            code: GatewayErrorCode::CapabilityNotSupported,
            message: format!(
                "CAPABILITY_NOT_SUPPORTED: 模型 `{model}` 不支持能力 `{capability}`。请切换支持该能力的模型，或在 AI 管理中心 → 模型路由开启跨供应商授权委派。"
            ),
            scope: Some("model".into()),
            metric: Some(capability.into()),
            used: None,
            limit: None,
            remaining: None,
            currency: None,
            resettable: false,
            reset_at: None,
            settings_path: "ai_admin:models".into(),
            admin_hint: "可在「AI 管理中心 → 模型与能力 / 模型路由」配置具备该能力的模型".into(),
        }
    }

    pub fn into_app_error(self) -> AppError {
        let code = self.code.as_str().to_string();
        let message = self.message.clone();
        let details = serde_json::to_value(&self).unwrap_or_else(|_| json!({ "code": code }));
        AppError::Structured {
            status: match self.code {
                GatewayErrorCode::ProviderRateLimited => axum::http::StatusCode::TOO_MANY_REQUESTS,
                GatewayErrorCode::ProviderQuotaExceeded => axum::http::StatusCode::PAYMENT_REQUIRED,
                GatewayErrorCode::ModelNotAvailable => axum::http::StatusCode::SERVICE_UNAVAILABLE,
                _ => axum::http::StatusCode::BAD_REQUEST,
            },
            code,
            message,
            details,
        }
    }
}

/// All 25 standardized model capabilities (Section 4).
pub const ALL_CAPABILITIES: &[&str] = &[
    "text",
    "streaming",
    "vision",
    "image_input",
    "image_generation",
    "image_edit",
    "file_input",
    "pdf_input",
    "audio_input",
    "audio_output",
    "video_input",
    "video_generation",
    "function_calling",
    "parallel_tool_calls",
    "structured_output",
    "json_mode",
    "reasoning",
    "web_search",
    "grounding",
    "code_execution",
    "context_caching",
    "embeddings",
    "rerank",
    "mcp",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityState {
    Supported,
    Unsupported,
    Unknown,
}

impl CapabilityState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "supported" | "true" | "1" | "yes" => Self::Supported,
            "unsupported" | "false" | "0" | "no" => Self::Unsupported,
            _ => Self::Unknown,
        }
    }
}

/// Capability provenance precedence (highest to lowest):
/// 1. ManualOverride > 2. ProviderMetadata > 3. VerifiedProbe > 4. BuiltinCatalog
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilitySource {
    ManualOverride,
    ProviderMetadata,
    VerifiedProbe,
    BuiltinCatalog,
}

impl CapabilitySource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ManualOverride => "manual_override",
            Self::ProviderMetadata => "provider_metadata",
            Self::VerifiedProbe => "verified_probe",
            Self::BuiltinCatalog => "builtin_catalog",
        }
    }

    pub fn precedence(self) -> u8 {
        match self {
            Self::ManualOverride => 4,
            Self::ProviderMetadata => 3,
            Self::VerifiedProbe => 2,
            Self::BuiltinCatalog => 1,
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "manual_override" => Self::ManualOverride,
            "provider_metadata" => Self::ProviderMetadata,
            "verified_probe" => Self::VerifiedProbe,
            _ => Self::BuiltinCatalog,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedCapability {
    pub state: CapabilityState,
    pub source: CapabilitySource,
}

pub type CapabilityMap = BTreeMap<String, ResolvedCapability>;

/// Structured multimodal content parts (Section 6).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentPart {
    Text { text: String },
    Image { asset_id: String, mime_type: String, name: Option<String> },
    Audio { asset_id: String, mime_type: String, name: Option<String> },
    Video { asset_id: String, mime_type: String, name: Option<String> },
    File { asset_id: String, mime_type: String, name: String, size_bytes: Option<u64> },
    ToolCall { call_id: String, name: String, arguments: Value },
    ToolResult { call_id: String, name: String, ok: bool, preview: String, evidence_id: Option<String> },
    ThinkingSummary { text: String },
    Citation { title: Option<String>, url: String, snippet: Option<String> },
    Chart { spec: Value },
    Code { language: String, code: String },
    Error { code: Option<String>, message: String, details: Option<Value> },
}

/// Optional per-request capability toggles passed from the dynamic Copilot composer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GatewayTurnOptions {
    pub reasoning_effort: Option<String>,
    pub enable_thinking: bool,
    pub enable_web_search: bool,
    pub enable_prompt_caching: bool,
    pub response_json_mode: bool,
    pub custom_headers: Vec<(String, String)>,
    pub api_version: Option<String>,
    pub organization_id: Option<String>,
    pub project_id: Option<String>,
    pub region: Option<String>,
}

/// Standard 17 internal streaming event types (Section 7).
pub fn sse_event_json(event_type: &str, payload: Value) -> Value {
    let mut obj = match payload {
        Value::Object(m) => m,
        other => {
            let mut m = serde_json::Map::new();
            m.insert("data".into(), other);
            m
        }
    };
    obj.insert("type".into(), json!(event_type));
    Value::Object(obj)
}
