use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct VaultMeta {
    pub password_hash: String,
    pub kdf_salt: String,
    pub canary_ciphertext: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub token_hash: String,
    pub created_at: String,
    pub expires_at: String,
    pub last_seen_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthType {
    Password,
    PrivateKey,
}

impl AuthType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::PrivateKey => "private_key",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "password" => Some(Self::Password),
            "private_key" => Some(Self::PrivateKey),
            _ => None,
        }
    }
}

/// Internal database row containing encrypted secrets (never serialized to API responses).
#[derive(Debug, Clone)]
pub struct HostRecord {
    pub id: String,
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub auth_type: AuthType,
    pub encrypted_password: Option<String>,
    pub encrypted_private_key: Option<String>,
    pub encrypted_passphrase: Option<String>,
    pub jump_host_id: Option<String>,
    pub tags: Vec<String>,
    pub notes: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownHostRecord {
    pub hostname: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint: String,
    pub first_seen_at: String,
    pub last_seen_at: String,
}

/// Public API view of a host (strictly excludes any secret material or ciphertext).
#[derive(Debug, Clone, Serialize)]
pub struct HostDto {
    pub id: String,
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub auth_type: AuthType,
    pub has_password: bool,
    pub has_private_key: bool,
    pub has_passphrase: bool,
    pub jump_host_id: Option<String>,
    pub tags: Vec<String>,
    pub notes: String,
    pub known_host: Option<KnownHostRecord>,
    pub connected: bool,
    pub active_channels: usize,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnippetRecord {
    pub id: String,
    pub name: String,
    pub command: String,
    pub description: String,
    pub tags: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct HostMetricInsert {
    pub host_id: String,
    pub sampled_at: String,
    pub cpu_percent: Option<f64>,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub mem_total_kb: i64,
    pub mem_used_kb: i64,
    pub mem_used_percent: f64,
    pub swap_total_kb: i64,
    pub swap_used_kb: i64,
    pub net_rx_bps: Option<f64>,
    pub net_tx_bps: Option<f64>,
    pub disk_max_percent: f64,
    pub container_running: i64,
    pub container_total: i64,
    pub payload_json: String,
}

// --- Phase 3: AI Providers, Proxy Settings, Action Proposals & Audit Logs ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderType {
    // Priority 1 Core Providers
    Gemini,
    Openai,
    Anthropic,
    Deepseek,
    OpenaiCompatible,
    #[serde(alias = "nexus-ai", alias = "nexus_ai")]
    Nexus,
    // Priority 2 Extended Providers
    Ollama,
    Qwen,
    Glm,
    Moonshot,
    Volcengine,
    Xai,
    Mistral,
    Openrouter,
    AzureOpenai,
    AwsBedrock,
    LmStudio,
    Vllm,
    Siliconflow,
    NewApi,
    OneApi,
}

impl ProviderType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Gemini => "gemini",
            Self::Openai => "openai",
            Self::Anthropic => "anthropic",
            Self::Deepseek => "deepseek",
            Self::OpenaiCompatible => "openai_compatible",
            Self::Nexus => "nexus",
            Self::Ollama => "ollama",
            Self::Qwen => "qwen",
            Self::Glm => "glm",
            Self::Moonshot => "moonshot",
            Self::Volcengine => "volcengine",
            Self::Xai => "xai",
            Self::Mistral => "mistral",
            Self::Openrouter => "openrouter",
            Self::AzureOpenai => "azure_openai",
            Self::AwsBedrock => "aws_bedrock",
            Self::LmStudio => "lm_studio",
            Self::Vllm => "vllm",
            Self::Siliconflow => "siliconflow",
            Self::NewApi => "new_api",
            Self::OneApi => "one_api",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "gemini" | "google" | "google_gemini" => Some(Self::Gemini),
            "openai" => Some(Self::Openai),
            "anthropic" | "claude" => Some(Self::Anthropic),
            "deepseek" => Some(Self::Deepseek),
            "openai_compatible" | "openai-compatible" | "compatible" | "custom" => {
                Some(Self::OpenaiCompatible)
            }
            "nexus" | "nexus_ai" | "nexus-ai" => Some(Self::Nexus),
            "ollama" => Some(Self::Ollama),
            "qwen" | "dashscope" => Some(Self::Qwen),
            "glm" | "zhipu" | "zhipuai" => Some(Self::Glm),
            "moonshot" | "kimi" => Some(Self::Moonshot),
            "volcengine" | "doubao" | "ark" => Some(Self::Volcengine),
            "xai" | "grok" => Some(Self::Xai),
            "mistral" => Some(Self::Mistral),
            "openrouter" => Some(Self::Openrouter),
            "azure_openai" | "azure-openai" | "azure" => Some(Self::AzureOpenai),
            "aws_bedrock" | "aws-bedrock" | "bedrock" => Some(Self::AwsBedrock),
            "lm_studio" | "lm-studio" | "lmstudio" => Some(Self::LmStudio),
            "vllm" => Some(Self::Vllm),
            "siliconflow" => Some(Self::Siliconflow),
            "new_api" | "new-api" => Some(Self::NewApi),
            "one_api" | "one-api" => Some(Self::OneApi),
            _ => None,
        }
    }

    pub fn default_base_url(&self) -> &'static str {
        match self {
            Self::Gemini => "https://generativelanguage.googleapis.com",
            Self::Openai => "https://api.openai.com/v1",
            Self::Anthropic => "https://api.anthropic.com",
            Self::Deepseek => "https://api.deepseek.com/v1",
            Self::OpenaiCompatible => "https://api.openai.com/v1",
            Self::Nexus => "http://127.0.0.1:8787/v1",
            Self::Ollama => "http://127.0.0.1:11434",
            Self::Qwen => "https://dashscope.aliyuncs.com/compatible-mode/v1",
            Self::Glm => "https://open.bigmodel.cn/api/paas/v4",
            Self::Moonshot => "https://api.moonshot.cn/v1",
            Self::Volcengine => "https://ark.cn-beijing.volces.com/api/v3",
            Self::Xai => "https://api.x.ai/v1",
            Self::Mistral => "https://api.mistral.ai/v1",
            Self::Openrouter => "https://openrouter.ai/api/v1",
            Self::AzureOpenai => "https://YOUR-RESOURCE.openai.azure.com/openai/deployments/YOUR-DEPLOYMENT",
            Self::AwsBedrock => "https://bedrock-runtime.us-east-1.amazonaws.com",
            Self::LmStudio => "http://127.0.0.1:1234/v1",
            Self::Vllm => "http://127.0.0.1:8000/v1",
            Self::Siliconflow => "https://api.siliconflow.cn/v1",
            Self::NewApi => "https://your-new-api.example.com/v1",
            Self::OneApi => "https://your-one-api.example.com/v1",
        }
    }

    /// True if this vendor uses an OpenAI-compatible chat/models framing.
    pub fn is_openai_wire(&self) -> bool {
        !matches!(
            self,
            Self::Gemini | Self::Anthropic | Self::Ollama | Self::AwsBedrock
        )
    }

    /// True if this vendor typically runs on localhost / intranet and should consult the LAN allowlist.
    pub fn is_local_provider(&self) -> bool {
        matches!(self, Self::Ollama | Self::LmStudio | Self::Vllm | Self::Nexus)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    Direct,
    Global,
    Custom,
}

impl ProxyMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Global => "global",
            Self::Custom => "custom",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "direct" => Some(Self::Direct),
            "global" => Some(Self::Global),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AiGlobalSettingsRecord {
    pub encrypted_global_proxy_url: Option<String>,
    pub updated_at: String,
}

/// Internal DB row with encrypted API key, optional encrypted custom proxy URL, and custom headers.
#[derive(Debug, Clone)]
pub struct AiProviderRecord {
    pub id: String,
    pub name: String,
    pub provider_type: ProviderType,
    pub base_url: String,
    pub model: String,
    pub encrypted_api_key: String,
    pub proxy_mode: ProxyMode,
    pub encrypted_custom_proxy_url: Option<String>,
    pub is_default: bool,
    pub encrypted_headers: Option<String>,
    pub api_version: Option<String>,
    pub organization_id: Option<String>,
    pub project_id: Option<String>,
    pub region: Option<String>,
    pub timeout_secs: u64,
    pub max_retries: u32,
    pub concurrency_limit: u32,
    pub rate_limit_rpm: u32,
    pub enabled: bool,
    pub last_verified_at: Option<String>,
    pub last_error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Public API view of an AI Provider (strictly never returns API key, headers, or proxy credentials).
#[derive(Debug, Clone, Serialize)]
pub struct AiProviderDto {
    pub id: String,
    pub name: String,
    pub provider_type: ProviderType,
    pub base_url: String,
    pub model: String,
    pub has_api_key: bool,
    pub proxy_mode: ProxyMode,
    pub has_custom_proxy: bool,
    pub custom_proxy_masked: Option<String>,
    pub is_default: bool,
    pub has_custom_headers: bool,
    pub api_version: Option<String>,
    pub organization_id: Option<String>,
    pub project_id: Option<String>,
    pub region: Option<String>,
    pub timeout_secs: u64,
    pub max_retries: u32,
    pub concurrency_limit: u32,
    pub rate_limit_rpm: u32,
    pub enabled: bool,
    pub last_verified_at: Option<String>,
    pub last_error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    ShellCommand,
    ConfigPatch,
    DockerAction,
    SysctlTune,
}

impl ActionKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ShellCommand => "shell_command",
            Self::ConfigPatch => "config_patch",
            Self::DockerAction => "docker_action",
            Self::SysctlTune => "sysctl_tune",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "shell_command" => Some(Self::ShellCommand),
            "config_patch" => Some(Self::ConfigPatch),
            "docker_action" => Some(Self::DockerAction),
            "sysctl_tune" => Some(Self::SysctlTune),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    Pending,
    Approved,
    Executing,
    Succeeded,
    Failed,
    Rejected,
    Expired,
    Cancelled,
    Unknown,
}

impl ProposalStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Executing => "executing",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "executing" => Some(Self::Executing),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "rejected" => Some(Self::Rejected),
            "expired" => Some(Self::Expired),
            "cancelled" => Some(Self::Cancelled),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionProposalRecord {
    pub id: String,
    pub host_id: String,
    pub provider_id: Option<String>,
    pub title: String,
    pub reason: String,
    pub action_kind: ActionKind,
    pub command: String,
    pub target_path: Option<String>,
    pub config_diff: Option<String>,
    pub new_file_content: Option<String>,
    pub risk_level: RiskLevel,
    pub rollback_plan: String,
    pub status: ProposalStatus,
    pub exit_code: Option<i32>,
    pub output_log: String,
    pub created_at: String,
    pub decided_at: Option<String>,
    pub completed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub id: i64,
    pub timestamp: String,
    pub category: String,
    pub host_id: Option<String>,
    pub host_name: Option<String>,
    pub action: String,
    pub summary: String,
    pub status: String,
    pub details_json: String,
}

#[derive(Debug, Clone)]
pub struct NewAuditLog {
    pub category: String,
    pub host_id: Option<String>,
    pub host_name: Option<String>,
    pub action: String,
    pub summary: String,
    pub status: String,
    pub details_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiChatSessionRecord {
    pub id: String,
    pub title: String,
    pub scope_mode: String, // "single" | "multi" | "all"
    pub host_ids: Vec<String>,
    pub provider_id: Option<String>,
    pub model: Option<String>,
    pub watch_enabled: bool,
    pub watch_interval_secs: u64,
    pub message_count: i64,
    pub last_message_preview: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiChatMessageRecord {
    pub id: String,
    pub session_id: String,
    pub role: String, // "user" | "assistant"
    pub content: String,
    #[serde(default)]
    pub attachments: Vec<crate::ai::attachments::AttachmentInfo>,
    pub tools: serde_json::Value,
    pub proposal_ids: Vec<String>,
    pub error: Option<String>,
    pub model: Option<String>,
    pub created_at: String,
}
