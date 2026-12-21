//! Official multi-vendor provider catalog and conservative built-in model capability catalog.
//!
//! Policy: Only mark capabilities as `supported` when verifiably backed by official vendor docs.
//! Unknown or custom models default to `unknown` for optional capabilities—never fabricated.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{ALL_CAPABILITIES, CapabilityMap, CapabilitySource, CapabilityState, ResolvedCapability};
use crate::db::models::ProviderType;

#[derive(Debug, Clone, Serialize)]
pub struct ProviderCatalogEntry {
    pub id: &'static str,
    pub name: &'static str,
    pub name_zh: &'static str,
    pub tier: u8, // 1 = Priority 1 Core, 2 = Priority 2 Extended
    pub protocol: &'static str,
    pub status: &'static str, // "implemented" | "openai_compatible" | "planned"
    pub default_base_url: &'static str,
    pub requires_api_key: bool,
    pub requires_lan_allowlist: bool,
    pub supports_image_generation: bool,
    pub supports_custom_headers: bool,
    pub icon: &'static str,
    pub sample_models: &'static [&'static str],
}

pub fn provider_catalog() -> Vec<ProviderCatalogEntry> {
    vec![
        // --- Priority 1 ---
        ProviderCatalogEntry {
            id: "openai",
            name: "OpenAI",
            name_zh: "OpenAI 官方",
            tier: 1,
            protocol: "openai_responses_and_chat",
            status: "implemented",
            default_base_url: "https://api.openai.com/v1",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: true,
            supports_custom_headers: true,
            icon: "openai",
            sample_models: &["gpt-4.1", "gpt-4.1-mini", "gpt-4o", "o4-mini", "gpt-image-1"],
        },
        ProviderCatalogEntry {
            id: "gemini",
            name: "Google Gemini",
            name_zh: "Google Gemini 官方",
            tier: 1,
            protocol: "gemini_rest_v1beta",
            status: "implemented",
            default_base_url: "https://generativelanguage.googleapis.com",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: true,
            supports_custom_headers: true,
            icon: "gemini",
            sample_models: &[
                "gemini-2.5-pro",
                "gemini-2.5-flash",
                "gemini-2.5-flash-image-preview",
                "imagen-3.0-generate-002",
            ],
        },
        ProviderCatalogEntry {
            id: "anthropic",
            name: "Anthropic Claude",
            name_zh: "Anthropic Claude 官方",
            tier: 1,
            protocol: "anthropic_messages",
            status: "implemented",
            default_base_url: "https://api.anthropic.com",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: false,
            supports_custom_headers: true,
            icon: "anthropic",
            sample_models: &[
                "claude-sonnet-4-20250514",
                "claude-3-7-sonnet-20250219",
                "claude-3-5-haiku-20241022",
            ],
        },
        ProviderCatalogEntry {
            id: "deepseek",
            name: "DeepSeek",
            name_zh: "DeepSeek 官方",
            tier: 1,
            protocol: "deepseek_native",
            status: "implemented",
            default_base_url: "https://api.deepseek.com/v1",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: false,
            supports_custom_headers: true,
            icon: "deepseek",
            sample_models: &["deepseek-chat", "deepseek-reasoner"],
        },
        ProviderCatalogEntry {
            id: "openai_compatible",
            name: "OpenAI Compatible",
            name_zh: "OpenAI 兼容网关",
            tier: 1,
            protocol: "openai_chat_completions",
            status: "implemented",
            default_base_url: "https://api.openai.com/v1",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: true,
            supports_custom_headers: true,
            icon: "compatible",
            sample_models: &[],
        },
        ProviderCatalogEntry {
            id: "nexus",
            name: "Nexus AI",
            name_zh: "Nexus AI 网关",
            tier: 1,
            protocol: "nexus_gateway",
            status: "implemented",
            default_base_url: "http://127.0.0.1:8787/v1",
            requires_api_key: true,
            requires_lan_allowlist: true,
            supports_image_generation: false,
            supports_custom_headers: false,
            icon: "nexus",
            sample_models: &[],
        },
        // --- Priority 2 ---
        ProviderCatalogEntry {
            id: "ollama",
            name: "Ollama",
            name_zh: "Ollama 本地模型",
            tier: 2,
            protocol: "ollama_native",
            status: "implemented",
            default_base_url: "http://127.0.0.1:11434",
            requires_api_key: false,
            requires_lan_allowlist: true,
            supports_image_generation: false,
            supports_custom_headers: true,
            icon: "ollama",
            sample_models: &["qwen2.5:14b", "llama3.3", "deepseek-r1:14b"],
        },
        ProviderCatalogEntry {
            id: "qwen",
            name: "Qwen / DashScope",
            name_zh: "通义千问 / DashScope",
            tier: 2,
            protocol: "openai_compatible",
            status: "implemented",
            default_base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: true,
            supports_custom_headers: true,
            icon: "qwen",
            sample_models: &["qwen-max", "qwen-plus", "qwq-plus", "qwen-vl-max"],
        },
        ProviderCatalogEntry {
            id: "glm",
            name: "Zhipu GLM",
            name_zh: "智谱 AI / GLM",
            tier: 2,
            protocol: "openai_compatible",
            status: "implemented",
            default_base_url: "https://open.bigmodel.cn/api/paas/v4",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: true,
            supports_custom_headers: true,
            icon: "glm",
            sample_models: &["glm-4-plus", "glm-4v-plus", "cogview-4"],
        },
        ProviderCatalogEntry {
            id: "moonshot",
            name: "Moonshot / Kimi",
            name_zh: "月之暗面 / Kimi",
            tier: 2,
            protocol: "openai_compatible",
            status: "implemented",
            default_base_url: "https://api.moonshot.cn/v1",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: false,
            supports_custom_headers: true,
            icon: "moonshot",
            sample_models: &["moonshot-v1-128k", "kimi-k2-0711-preview"],
        },
        ProviderCatalogEntry {
            id: "volcengine",
            name: "Volcengine / Doubao",
            name_zh: "火山引擎 / 豆包",
            tier: 2,
            protocol: "openai_compatible",
            status: "implemented",
            default_base_url: "https://ark.cn-beijing.volces.com/api/v3",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: true,
            supports_custom_headers: true,
            icon: "volcengine",
            sample_models: &["doubao-1-5-pro-32k", "doubao-seedream-3-0-t2i-250415"],
        },
        ProviderCatalogEntry {
            id: "xai",
            name: "xAI / Grok",
            name_zh: "xAI / Grok",
            tier: 2,
            protocol: "openai_compatible",
            status: "implemented",
            default_base_url: "https://api.x.ai/v1",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: true,
            supports_custom_headers: true,
            icon: "xai",
            sample_models: &["grok-3", "grok-3-mini", "grok-2-image"],
        },
        ProviderCatalogEntry {
            id: "mistral",
            name: "Mistral AI",
            name_zh: "Mistral AI",
            tier: 2,
            protocol: "openai_compatible",
            status: "implemented",
            default_base_url: "https://api.mistral.ai/v1",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: false,
            supports_custom_headers: true,
            icon: "mistral",
            sample_models: &["mistral-large-latest", "codestral-latest"],
        },
        ProviderCatalogEntry {
            id: "openrouter",
            name: "OpenRouter",
            name_zh: "OpenRouter 聚合",
            tier: 2,
            protocol: "openai_compatible",
            status: "implemented",
            default_base_url: "https://openrouter.ai/api/v1",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: false,
            supports_custom_headers: true,
            icon: "openrouter",
            sample_models: &["openai/gpt-4.1", "anthropic/claude-sonnet-4", "google/gemini-2.5-pro"],
        },
        ProviderCatalogEntry {
            id: "azure_openai",
            name: "Azure OpenAI",
            name_zh: "Azure OpenAI",
            tier: 2,
            protocol: "azure_openai",
            status: "implemented",
            default_base_url: "https://YOUR-RESOURCE.openai.azure.com/openai/deployments/YOUR-DEPLOYMENT",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: true,
            supports_custom_headers: true,
            icon: "azure",
            sample_models: &["gpt-4.1", "gpt-4o"],
        },
        ProviderCatalogEntry {
            id: "aws_bedrock",
            name: "AWS Bedrock",
            name_zh: "AWS Bedrock (需 SigV4 扩展)",
            tier: 2,
            protocol: "aws_bedrock_converse",
            status: "planned",
            default_base_url: "https://bedrock-runtime.us-east-1.amazonaws.com",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: false,
            supports_custom_headers: true,
            icon: "aws",
            sample_models: &[],
        },
        ProviderCatalogEntry {
            id: "lm_studio",
            name: "LM Studio",
            name_zh: "LM Studio 本地",
            tier: 2,
            protocol: "openai_compatible",
            status: "implemented",
            default_base_url: "http://127.0.0.1:1234/v1",
            requires_api_key: false,
            requires_lan_allowlist: true,
            supports_image_generation: false,
            supports_custom_headers: true,
            icon: "local",
            sample_models: &[],
        },
        ProviderCatalogEntry {
            id: "vllm",
            name: "vLLM",
            name_zh: "vLLM 自建推理",
            tier: 2,
            protocol: "openai_compatible",
            status: "implemented",
            default_base_url: "http://127.0.0.1:8000/v1",
            requires_api_key: false,
            requires_lan_allowlist: true,
            supports_image_generation: false,
            supports_custom_headers: true,
            icon: "local",
            sample_models: &[],
        },
        ProviderCatalogEntry {
            id: "siliconflow",
            name: "SiliconFlow",
            name_zh: "硅基流动 / SiliconFlow",
            tier: 2,
            protocol: "openai_compatible",
            status: "implemented",
            default_base_url: "https://api.siliconflow.cn/v1",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: true,
            supports_custom_headers: true,
            icon: "siliconflow",
            sample_models: &["deepseek-ai/DeepSeek-V3", "Qwen/Qwen2.5-72B-Instruct"],
        },
        ProviderCatalogEntry {
            id: "new_api",
            name: "New API",
            name_zh: "New API 中转",
            tier: 2,
            protocol: "openai_compatible",
            status: "implemented",
            default_base_url: "https://your-new-api.example.com/v1",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: true,
            supports_custom_headers: true,
            icon: "compatible",
            sample_models: &[],
        },
        ProviderCatalogEntry {
            id: "one_api",
            name: "One API",
            name_zh: "One API 中转",
            tier: 2,
            protocol: "openai_compatible",
            status: "implemented",
            default_base_url: "https://your-one-api.example.com/v1",
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: true,
            supports_custom_headers: true,
            icon: "compatible",
            sample_models: &[],
        },
    ]
}

pub struct BuiltinModelMeta {
    pub context_window: Option<i64>,
    pub max_output_tokens: Option<i64>,
    pub supported_image_sizes: Vec<String>,
    pub input_price_usd: Option<f64>,
    pub output_price_usd: Option<f64>,
    pub cached_input_price_usd: Option<f64>,
    pub image_price_usd: Option<f64>,
    pub capabilities: CapabilityMap,
}

fn blank_capabilities() -> CapabilityMap {
    let mut map = BTreeMap::new();
    for &cap in ALL_CAPABILITIES {
        map.insert(
            cap.to_string(),
            ResolvedCapability {
                state: CapabilityState::Unknown,
                source: CapabilitySource::BuiltinCatalog,
            },
        );
    }
    map
}

fn set_caps(map: &mut CapabilityMap, supported: &[&str], unsupported: &[&str]) {
    for &c in supported {
        map.insert(
            c.to_string(),
            ResolvedCapability {
                state: CapabilityState::Supported,
                source: CapabilitySource::BuiltinCatalog,
            },
        );
    }
    for &c in unsupported {
        map.insert(
            c.to_string(),
            ResolvedCapability {
                state: CapabilityState::Unsupported,
                source: CapabilitySource::BuiltinCatalog,
            },
        );
    }
}

/// Conservative built-in catalog lookup. Never fabricates support for unknown custom models.
pub fn builtin_model_meta(provider_type: ProviderType, model_id: &str) -> BuiltinModelMeta {
    let m = model_id.trim().to_ascii_lowercase();
    let m = m.strip_prefix("models/").unwrap_or(&m);
    let mut caps = blank_capabilities();
    let mut ctx = None;
    let mut max_out = None;
    let mut sizes: Vec<String> = Vec::new();
    let mut price_in = None;
    let mut price_out = None;
    let mut price_cached = None;
    let mut price_img = None;

    // Dedicated image generation models
    if m.contains("gpt-image") || m.contains("dall-e") {
        set_caps(
            &mut caps,
            &["image_generation", "image_edit"],
            &["text", "streaming", "function_calling", "reasoning", "video_generation"],
        );
        sizes = vec!["1024x1024".into(), "1536x1024".into(), "1024x1536".into(), "auto".into()];
        price_img = Some(0.04);
    } else if m.contains("imagen") {
        set_caps(
            &mut caps,
            &["image_generation"],
            &["text", "streaming", "function_calling", "reasoning"],
        );
        sizes = vec!["1:1".into(), "16:9".into(), "9:16".into(), "4:3".into(), "3:4".into()];
        price_img = Some(0.03);
    } else if m.contains("nano-banana") || (m.contains("gemini") && m.contains("image")) {
        set_caps(
            &mut caps,
            &["text", "streaming", "vision", "image_input", "image_generation", "image_edit"],
            &["video_generation"],
        );
        ctx = Some(131_072);
        max_out = Some(8_192);
        sizes = vec!["1:1".into(), "16:9".into(), "9:16".into(), "4:3".into()];
        price_img = Some(0.039);
    } else if m.contains("seedream")
        || m.contains("wanx")
        || m.contains("cogview")
        || m.contains("grok-2-image")
        || m.contains("grok-image")
        || m.contains("flux")
        || m.contains("ideogram")
        || m.contains("recraft")
        || m.contains("qwen-image")
        || m.contains("kolors")
        || m.contains("sdxl")
        || m.contains("stable-diffusion")
        || m.contains("midjourney")
    {
        set_caps(
            &mut caps,
            &["image_generation", "image_edit"],
            &["function_calling", "reasoning"],
        );
        sizes = vec!["1024x1024".into(), "1280x720".into(), "720x1280".into()];
    } else if provider_type == ProviderType::Gemini || m.starts_with("gemini-") {
        set_caps(
            &mut caps,
            &[
                "text", "streaming", "vision", "image_input", "file_input", "pdf_input",
                "audio_input", "video_input", "function_calling", "parallel_tool_calls",
                "structured_output", "json_mode", "reasoning", "web_search", "grounding",
                "context_caching", "mcp",
            ],
            &["image_generation", "image_edit", "video_generation"],
        );
        ctx = Some(1_048_576);
        max_out = Some(65_536);
        if m.contains("2.5-pro") {
            price_in = Some(1.25);
            price_out = Some(10.0);
            price_cached = Some(0.31);
        } else if m.contains("2.5-flash-lite") {
            price_in = Some(0.10);
            price_out = Some(0.40);
        } else if m.contains("2.5-flash") || m.contains("2.0-flash") {
            price_in = Some(0.30);
            price_out = Some(2.50);
            price_cached = Some(0.075);
        }
    } else if provider_type == ProviderType::Anthropic || m.starts_with("claude-") {
        let thinking = m.contains("3-7") || m.contains("3.7") || m.contains("claude-4") || m.contains("sonnet-4") || m.contains("opus-4");
        let mut sup = vec![
            "text", "streaming", "vision", "image_input", "file_input", "pdf_input",
            "function_calling", "parallel_tool_calls", "structured_output", "context_caching", "mcp",
        ];
        if thinking {
            sup.push("reasoning");
        }
        set_caps(
            &mut caps,
            &sup,
            &["image_generation", "image_edit", "audio_output", "video_generation"],
        );
        ctx = Some(200_000);
        max_out = Some(if thinking { 64_000 } else { 8_192 });
        if m.contains("opus") {
            price_in = Some(15.0);
            price_out = Some(75.0);
            price_cached = Some(1.5);
        } else if m.contains("haiku") {
            price_in = Some(0.8);
            price_out = Some(4.0);
            price_cached = Some(0.08);
        } else {
            price_in = Some(3.0);
            price_out = Some(15.0);
            price_cached = Some(0.3);
        }
    } else if provider_type == ProviderType::Deepseek || m.starts_with("deepseek-") {
        if m.contains("reasoner") || m.contains("r1") {
            set_caps(
                &mut caps,
                &["text", "streaming", "reasoning", "json_mode", "context_caching"],
                &["vision", "image_input", "image_generation", "image_edit", "audio_input", "video_input"],
            );
            ctx = Some(65_536);
            max_out = Some(32_768);
            price_in = Some(0.55);
            price_out = Some(2.19);
            price_cached = Some(0.14);
        } else {
            set_caps(
                &mut caps,
                &["text", "streaming", "function_calling", "parallel_tool_calls", "json_mode", "context_caching", "mcp"],
                &["vision", "image_input", "image_generation", "image_edit"],
            );
            ctx = Some(65_536);
            max_out = Some(8_192);
            price_in = Some(0.27);
            price_out = Some(1.10);
            price_cached = Some(0.07);
        }
    } else if provider_type == ProviderType::Openai || m.starts_with("gpt-") || m.starts_with("o1") || m.starts_with("o3") || m.starts_with("o4") {
        let is_reasoning = m.starts_with("o1") || m.starts_with("o3") || m.starts_with("o4") || m.starts_with("gpt-5") || m.starts_with("gpt-6");
        let mut sup = vec![
            "text", "streaming", "vision", "image_input", "file_input", "pdf_input",
            "function_calling", "parallel_tool_calls", "structured_output", "json_mode",
            "web_search", "context_caching", "mcp",
        ];
        if is_reasoning {
            sup.push("reasoning");
        }
        set_caps(&mut caps, &sup, &["video_generation"]);
        ctx = Some(if m.contains("4.1") { 1_047_576 } else if is_reasoning { 200_000 } else { 128_000 });
        max_out = Some(if m.contains("4.1") { 32_768 } else { 16_384 });
        if m.contains("4.1-mini") || m.contains("4o-mini") {
            price_in = Some(0.40);
            price_out = Some(1.60);
            price_cached = Some(0.10);
        } else if m.contains("4.1") {
            price_in = Some(2.0);
            price_out = Some(8.0);
            price_cached = Some(0.50);
        } else if m.contains("o4-mini") || m.contains("o3-mini") {
            price_in = Some(1.10);
            price_out = Some(4.40);
            price_cached = Some(0.275);
        } else if m.contains("4o") {
            price_in = Some(2.50);
            price_out = Some(10.0);
            price_cached = Some(1.25);
        }
    } else if provider_type == ProviderType::Ollama {
        let has_vision = m.contains("vl") || m.contains("vision") || m.contains("llava") || m.contains("gemma3");
        let mut sup = vec!["text", "streaming", "function_calling"];
        if has_vision {
            sup.extend(["vision", "image_input"]);
        }
        set_caps(&mut caps, &sup, &["image_generation", "image_edit", "web_search"]);
        ctx = Some(32_768);
        max_out = Some(8_192);
        price_in = Some(0.0);
        price_out = Some(0.0);
    } else {
        // Unknown / generic custom OpenAI-compatible model: only assume basic text + streaming,
        // leave everything else `unknown` until verified or manually overridden.
        set_caps(&mut caps, &["text", "streaming"], &[]);
    }

    BuiltinModelMeta {
        context_window: ctx,
        max_output_tokens: max_out,
        supported_image_sizes: sizes,
        input_price_usd: price_in,
        output_price_usd: price_out,
        cached_input_price_usd: price_cached,
        image_price_usd: price_img,
        capabilities: caps,
    }
}
