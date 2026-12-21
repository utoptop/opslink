# OpsLink AI Copilot 2.0 — Provider Implementation Matrix & Guide (`v2.0.0`)

> **Strict Honesty Policy**: Status explicitly separates **Code + Mock/Contract Verified** from **Live-Verified (Real Upstream API)**. No vendor is claimed live-verified unless actually exercised against its real upstream endpoint.

## 1. Priority 1 Core Providers (Native Protocol Adapters)

| Provider (`provider_type`) | Protocol / API | Implementation Status (`v2.0.0`) | Verification Level | Notes |
|---|---|---|---|---|
| **OpenAI Official** (`openai`) | Responses API (`/v1/responses`) + Chat Completions (`/v1/chat/completions`) + Images API (`/v1/images/generations`, `/v1/images/edits`) + `/v1/models` | **Implemented** | **Code + Mock/Contract Verified** (`phase3`, `phase5`) | Full backward compatibility with existing saved providers; native `gpt-image-1` / `dall-e-3` image generation & editing |
| **Google Gemini** (`gemini`) | REST v1beta (`:streamGenerateContent`, `:generateContent`, `:predict` Imagen, `/v1beta/models`) | **Implemented** | **Code + Mock/Contract Verified** (`phase3`, `phase5`) | Function calling + `thoughtSignature`, inline multimodal, native image generation (`gemini-2.5-flash-image-preview`) & Imagen, Google Search Grounding, Thinking config |
| **Anthropic Claude** (`anthropic`) | Native Messages API (`/v1/messages`, `x-api-key`, `anthropic-version`, SSE) | **Implemented** | **Code + Mock/Contract Verified** (`phase5::t2`, `phase5::t3`) | Streaming text, Extended Thinking (`thinking_delta` → `reasoning_summary_delta`), `tool_use`/`tool_result`, Vision, Prompt Caching; truthfully returns `CAPABILITY_NOT_SUPPORTED` for direct image generation |
| **DeepSeek** (`deepseek`) | Official Chat Completions (`https://api.deepseek.com/v1/chat/completions`) | **Implemented** | **Code + Mock/Contract Verified** (`phase5::t2`) | Native `reasoning_content` SSE extraction for `deepseek-reasoner` + `deepseek-chat` tool calling |
| **Ollama** (`ollama`) | Native `/api/tags` + `/api/chat` NDJSON streaming | **Implemented** | **Code + Mock/Contract Verified** (`phase5::t2`) | Strictly gated by admin LAN allowlist (`ai/security/lan-allowlist`) — blocked by SSRF guard until explicitly allowlisted |
| **OpenAI Compatible** (`openai_compatible`) | Custom Base URL + Vault-encrypted custom headers + `/models` sync + Capability Overrides | **Implemented** | **Code + Mock/Contract Verified** | Supports private gateways, proxies & custom deployments |
| **Nexus AI** (`nexus`) | OpenAI-compatible + native `/api/v1/requests/{id}` receipts | **Implemented** | **Live-Verified (earlier v0.10+)** + **Mock/Contract Verified** | Zero regression; existing rows preserved across v13 migration |

---

## 2. Priority 2 Extended Providers (14 Catalog Presets)

All 14 extended vendors below are registered in `src/ai/gateway/catalog.rs`, exposed via `GET /api/v1/ai/gateway/catalog`, selectable in `AiAdminCenter` & `AiSettingsModal`, and routed through the OpenAI-Compatible / Azure / Bedrock adapter paths:

| Provider (`provider_type`) | Adapter Family | Requires LAN Allowlist | Status (`v2.0.0`) |
|---|---|---|---|
| **Qwen / DashScope** (`qwen`) | OpenAI-Compatible (`dashscope.aliyuncs.com`) | No | Implemented (Preset + OpenAI-compat; **Not Live-Verified**) |
| **GLM / Zhipu AI** (`glm`) | OpenAI-Compatible (`open.bigmodel.cn`) | No | Implemented (Preset + OpenAI-compat; **Not Live-Verified**) |
| **Moonshot / Kimi** (`moonshot`) | OpenAI-Compatible (`api.moonshot.cn`) | No | Implemented (Preset + OpenAI-compat; **Not Live-Verified**) |
| **Volcengine / Doubao** (`doubao`) | OpenAI-Compatible (`ark.cn-beijing.volces.com`) | No | Implemented (Preset + OpenAI-compat; **Not Live-Verified**) |
| **xAI / Grok** (`xai`) | OpenAI-Compatible (`api.x.ai`) | No | Implemented (Preset + OpenAI-compat; **Not Live-Verified**) |
| **Mistral** (`mistral`) | OpenAI-Compatible (`api.mistral.ai`) | No | Implemented (Preset + OpenAI-compat; **Not Live-Verified**) |
| **OpenRouter** (`openrouter`) | OpenAI-Compatible (`openrouter.ai/api/v1`) | No | Implemented (Preset + OpenAI-compat; **Not Live-Verified**) |
| **Azure OpenAI** (`azure_openai`) | Azure Deployment (`api-key` + `api-version`) | No | Implemented (Header & query routing; **Not Live-Verified**) |
| **AWS Bedrock** (`bedrock`) | Bedrock OpenAI-Compatible Gateway / Region Config | No | Implemented (Gateway/region config; raw SigV4 ConverseStream requires gateway proxy; **Not Live-Verified**) |
| **LM Studio** (`lmstudio`) | OpenAI-Compatible Local (`http://127.0.0.1:1234/v1`) | **Yes** | Implemented (SSRF-guarded; **Not Live-Verified**) |
| **vLLM** (`vllm`) | OpenAI-Compatible Intranet (`http://127.0.0.1:8000/v1`) | **Yes** | Implemented (SSRF-guarded; **Not Live-Verified**) |
| **SiliconFlow** (`siliconflow`) | OpenAI-Compatible (`api.siliconflow.cn/v1`) | No | Implemented (Preset + OpenAI-compat; **Not Live-Verified**) |
| **New API** (`newapi`) | OpenAI-Compatible Self-Hosted | Optional | Implemented (Preset + OpenAI-compat; **Not Live-Verified**) |
| **One API** (`oneapi`) | OpenAI-Compatible Self-Hosted | Optional | Implemented (Preset + OpenAI-compat; **Not Live-Verified**) |

---

## 3. Multi-Instance & Credential Security Policy
- Every provider instance has a unique UUID (`ai_providers.id`); multiple instances of the same vendor (e.g., `Claude Prod`, `Claude Staging`) coexist cleanly (`t2` verified).
- API keys, custom proxy URLs, and `custom_headers` are AES-256-GCM encrypted via `VaultManager` with row-bound AAD (`ai_provider:{id}:api_key`, `ai_provider:{id}:custom_headers`) and are NEVER returned in plaintext by any API (`has_api_key` / `has_custom_headers` booleans only).
