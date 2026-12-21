//! Real native protocol adapters for OpsLink AI Copilot 2.0:
//! - Anthropic Claude Messages API (`/v1/messages`, SSE, Tool Use, Vision, PDF, Extended Thinking, Prompt Caching)
//! - DeepSeek official API (`reasoning_content` extraction + capability-gated tool calling)
//! - Ollama native API (`/api/chat` NDJSON streaming + `/api/tags` + Vision + Tool Calling + LAN allowlist)
//! - OpenAI / Gemini / Nexus / Azure OpenAI / OpenRouter / OpenAI-Compatible unified dispatch

use std::collections::BTreeMap;

use futures_util::StreamExt;
use reqwest::Client;
use serde_json::{Value, json};

use super::GatewayTurnOptions;
use crate::ai::meter;
use crate::ai::providers::{
    ConversationTurn, LlmToolCall, LlmTurnResult, ProviderEndpoint, openai_root,
    stream_gemini_turn, stream_openai_turn,
};
use crate::ai::tools::ToolSpec;
use crate::db::models::ProviderType;
use crate::error::{AppError, AppResult};

fn truncate_err(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= 500 {
        trimmed.to_string()
    } else {
        format!("{}…", trimmed.chars().take(500).collect::<String>())
    }
}

/// Callback pair emitted by unified streaming adapters: text deltas & public reasoning summaries.
pub struct StreamCallbacks<'a> {
    pub on_text: &'a mut (dyn FnMut(String) + Send),
    pub on_reasoning: &'a mut (dyn FnMut(String) + Send),
}

/// Unified multi-provider turn dispatcher.
pub async fn stream_unified_turn(
    endpoint: ProviderEndpoint<'_>,
    system_prompt: &str,
    turns: &[ConversationTurn],
    tools: &[ToolSpec],
    opts: &GatewayTurnOptions,
    callbacks: &mut StreamCallbacks<'_>,
) -> AppResult<LlmTurnResult> {
    match endpoint.provider_type {
        ProviderType::Anthropic => {
            stream_anthropic_turn(endpoint, system_prompt, turns, tools, opts, callbacks).await
        }
        ProviderType::Deepseek => {
            stream_deepseek_turn(endpoint, system_prompt, turns, tools, opts, callbacks).await
        }
        ProviderType::Ollama => {
            stream_ollama_turn(endpoint, system_prompt, turns, tools, opts, callbacks).await
        }
        ProviderType::Gemini => {
            stream_gemini_turn(endpoint, system_prompt, turns, tools, |chunk| {
                (callbacks.on_text)(chunk)
            })
            .await
        }
        ProviderType::AwsBedrock => Err(super::StructuredGatewayError::capability_not_supported(
            endpoint.model,
            "aws_bedrock_sigv4",
        )
        .into_app_error()),
        ProviderType::AzureOpenai => {
            stream_azure_openai_turn(endpoint, system_prompt, turns, tools, opts, callbacks).await
        }
        ProviderType::Openai
        | ProviderType::Nexus
        | ProviderType::OpenaiCompatible
        | ProviderType::Qwen
        | ProviderType::Glm
        | ProviderType::Moonshot
        | ProviderType::Volcengine
        | ProviderType::Xai
        | ProviderType::Mistral
        | ProviderType::Openrouter
        | ProviderType::LmStudio
        | ProviderType::Vllm
        | ProviderType::Siliconflow
        | ProviderType::NewApi
        | ProviderType::OneApi => {
            if !opts.custom_headers.is_empty()
                || endpoint.provider_type == ProviderType::Openrouter
                || opts.response_json_mode
            {
                stream_openai_compat_with_headers(
                    endpoint,
                    system_prompt,
                    turns,
                    tools,
                    opts,
                    callbacks,
                )
                .await
            } else {
                stream_openai_turn(endpoint, system_prompt, turns, tools, |chunk| {
                    (callbacks.on_text)(chunk)
                })
                .await
            }
        }
    }
}

// =============================================================================
// 1. Anthropic Claude Messages API Adapter (`/v1/messages` + SSE)
// =============================================================================

pub fn anthropic_root(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    trimmed
        .strip_suffix("/v1/messages")
        .or_else(|| trimmed.strip_suffix("/v1"))
        .unwrap_or(trimmed)
        .to_string()
}

fn build_anthropic_messages(turns: &[ConversationTurn]) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let mut pending_tool_results: Vec<Value> = Vec::new();

    let flush_tool_results = |out: &mut Vec<Value>, pending: &mut Vec<Value>| {
        if !pending.is_empty() {
            out.push(json!({
                "role": "user",
                "content": std::mem::take(pending),
            }));
        }
    };

    for turn in turns {
        match turn {
            ConversationTurn::User(text, attachments) => {
                flush_tool_results(&mut out, &mut pending_tool_results);
                let mut blocks = Vec::new();
                for att in attachments {
                    if att.mime == "application/pdf" {
                        blocks.push(json!({
                            "type": "document",
                            "source": {
                                "type": "base64",
                                "media_type": "application/pdf",
                                "data": att.data,
                            }
                        }));
                    } else if att.mime.starts_with("image/") {
                        blocks.push(json!({
                            "type": "image",
                            "source": {
                                "type": "base64",
                                "media_type": att.mime,
                                "data": att.data,
                            }
                        }));
                    }
                }
                if !text.is_empty() || blocks.is_empty() {
                    blocks.push(json!({ "type": "text", "text": text }));
                }
                out.push(json!({ "role": "user", "content": blocks }));
            }
            ConversationTurn::Assistant {
                text, tool_calls, ..
            } => {
                flush_tool_results(&mut out, &mut pending_tool_results);
                let mut blocks = Vec::new();
                if !text.is_empty() {
                    blocks.push(json!({ "type": "text", "text": text }));
                }
                for tc in tool_calls {
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": tc.id,
                        "name": tc.name,
                        "input": tc.arguments,
                    }));
                }
                if !blocks.is_empty() {
                    out.push(json!({ "role": "assistant", "content": blocks }));
                }
            }
            ConversationTurn::ToolResult {
                call_id,
                result_json,
                ..
            } => {
                pending_tool_results.push(json!({
                    "type": "tool_result",
                    "tool_use_id": call_id,
                    "content": result_json.to_string(),
                }));
            }
        }
    }
    flush_tool_results(&mut out, &mut pending_tool_results);
    out
}

pub async fn stream_anthropic_turn(
    endpoint_cfg: ProviderEndpoint<'_>,
    system_prompt: &str,
    turns: &[ConversationTurn],
    tools: &[ToolSpec],
    opts: &GatewayTurnOptions,
    callbacks: &mut StreamCallbacks<'_>,
) -> AppResult<LlmTurnResult> {
    let root = anthropic_root(endpoint_cfg.base_url);
    let url = format!("{root}/v1/messages");
    let api_version = opts
        .api_version
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("2023-06-01");

    let system_block = if opts.enable_prompt_caching {
        json!([{
            "type": "text",
            "text": system_prompt,
            "cache_control": { "type": "ephemeral" }
        }])
    } else {
        json!(system_prompt)
    };

    let messages = build_anthropic_messages(turns);
    let mut body = json!({
        "model": endpoint_cfg.model,
        "max_tokens": if opts.enable_thinking { 16384 } else { 8192 },
        "stream": true,
        "system": system_block,
        "messages": messages,
    });

    if opts.enable_thinking {
        body["thinking"] = json!({
            "type": "enabled",
            "budget_tokens": 4096
        });
    } else {
        body["temperature"] = json!(0.2);
    }

    if !tools.is_empty() {
        let mut tool_defs: Vec<Value> = tools
            .iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.parameters,
                })
            })
            .collect();
        if opts.enable_prompt_caching
            && let Some(last) = tool_defs.last_mut()
        {
            last["cache_control"] = json!({ "type": "ephemeral" });
        }
        body["tools"] = json!(tool_defs);
    }

    let mut req = endpoint_cfg
        .client
        .post(&url)
        .header("x-api-key", endpoint_cfg.api_key)
        .header("anthropic-version", api_version)
        .header("content-type", "application/json");
    for (k, v) in &opts.custom_headers {
        req = req.header(k.as_str(), v.as_str());
    }

    let resp = req
        .json(&body)
        .send()
        .await
        .map_err(|e| AppError::Upstream(format!("Anthropic request failed: {e}")))?;
    meter::response(&resp, "anthropic/messages");

    if !resp.status().is_success() {
        let status = resp.status();
        let err_text = resp.text().await.unwrap_or_default();
        return Err(AppError::Upstream(format!(
            "Anthropic API error ({status}): {}",
            truncate_err(&err_text)
        )));
    }

    let mut input_tokens = 0u64;
    let mut output_tokens = 0u64;
    let mut full_text = String::new();
    let mut tool_blocks: BTreeMap<usize, (String, String, String)> = BTreeMap::new();

    let mut stream = resp.bytes_stream();
    let mut buf = String::new();

    while let Some(chunk) = stream.next().await {
        let bytes =
            chunk.map_err(|e| AppError::Upstream(format!("Anthropic stream error: {e}")))?;
        buf.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(nl) = buf.find('\n') {
            let line = buf[..nl].trim().to_string();
            buf.drain(..=nl);
            let Some(data) = line.strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data.is_empty() || data == "[DONE]" {
                continue;
            }
            let Ok(ev) = serde_json::from_str::<Value>(data) else {
                continue;
            };
            match ev.get("type").and_then(Value::as_str).unwrap_or("") {
                "message_start" => {
                    if let Some(u) = ev.pointer("/message/usage") {
                        meter::usage(u);
                        if let Some(i) = u.get("input_tokens").and_then(Value::as_u64) {
                            input_tokens = i;
                        }
                        if let Some(o) = u.get("output_tokens").and_then(Value::as_u64) {
                            output_tokens = o;
                        }
                    }
                }
                "content_block_start" => {
                    let idx = ev.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                    if let Some(cb) = ev.get("content_block")
                        && cb.get("type").and_then(Value::as_str) == Some("tool_use")
                    {
                        let id = cb
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let name = cb
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let initial = cb
                            .get("input")
                            .filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
                            .map(|v| v.to_string())
                            .unwrap_or_default();
                        tool_blocks.insert(idx, (id, name, initial));
                    }
                }
                "content_block_delta" => {
                    let idx = ev.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                    if let Some(delta) = ev.get("delta") {
                        match delta.get("type").and_then(Value::as_str).unwrap_or("") {
                            "text_delta" => {
                                if let Some(txt) = delta.get("text").and_then(Value::as_str)
                                    && !txt.is_empty()
                                {
                                    full_text.push_str(txt);
                                    (callbacks.on_text)(txt.to_string());
                                }
                            }
                            "thinking_delta" => {
                                if let Some(th) = delta.get("thinking").and_then(Value::as_str)
                                    && !th.is_empty()
                                {
                                    (callbacks.on_reasoning)(th.to_string());
                                }
                            }
                            "input_json_delta" => {
                                if let Some(pj) = delta.get("partial_json").and_then(Value::as_str)
                                    && let Some(entry) = tool_blocks.get_mut(&idx)
                                {
                                    entry.2.push_str(pj);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "message_delta" => {
                    if let Some(u) = ev.get("usage") {
                        meter::usage(u);
                        if let Some(o) = u.get("output_tokens").and_then(Value::as_u64) {
                            output_tokens = o;
                        }
                    }
                }
                "error" => {
                    let msg = ev
                        .pointer("/error/message")
                        .and_then(Value::as_str)
                        .unwrap_or("Anthropic stream error");
                    return Err(AppError::Upstream(format!("Anthropic error: {msg}")));
                }
                _ => {}
            }
        }
    }

    let mut tool_calls = Vec::new();
    for (idx, (id, name, raw_args)) in tool_blocks {
        if name.is_empty() {
            continue;
        }
        let parsed: Value = if raw_args.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(&raw_args).unwrap_or_else(|_| json!({}))
        };
        let call_id = if id.is_empty() {
            format!("toolu_{idx}")
        } else {
            id
        };
        tool_calls.push(LlmToolCall::new(call_id, name, parsed));
    }

    Ok(LlmTurnResult {
        usage: (input_tokens, output_tokens),
        images: Vec::new(),
        text: full_text,
        tool_calls,
        raw_gemini_parts: None,
        responses: None,
    })
}

// =============================================================================
// 2. DeepSeek Official API Adapter (`reasoning_content` + Capability Gating)
// =============================================================================

pub async fn stream_deepseek_turn(
    endpoint_cfg: ProviderEndpoint<'_>,
    system_prompt: &str,
    turns: &[ConversationTurn],
    tools: &[ToolSpec],
    opts: &GatewayTurnOptions,
    callbacks: &mut StreamCallbacks<'_>,
) -> AppResult<LlmTurnResult> {
    let is_reasoner = endpoint_cfg.model.to_ascii_lowercase().contains("reasoner")
        || endpoint_cfg.model.to_ascii_lowercase().contains("r1");
    // DeepSeek reasoner models do not accept `temperature` or unsupported function schemas cleanly
    let effective_tools: &[ToolSpec] = if is_reasoner { &[] } else { tools };
    stream_openai_compat_with_headers(
        endpoint_cfg,
        system_prompt,
        turns,
        effective_tools,
        opts,
        callbacks,
    )
    .await
}

// =============================================================================
// 3. Azure OpenAI & OpenAI-Compatible with Custom Headers / Reasoning Summary
// =============================================================================

async fn stream_azure_openai_turn(
    endpoint_cfg: ProviderEndpoint<'_>,
    system_prompt: &str,
    turns: &[ConversationTurn],
    tools: &[ToolSpec],
    opts: &GatewayTurnOptions,
    callbacks: &mut StreamCallbacks<'_>,
) -> AppResult<LlmTurnResult> {
    let api_ver = opts
        .api_version
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("2024-10-21");
    let base = endpoint_cfg.base_url.trim().trim_end_matches('/');
    let url = if base.contains("chat/completions") {
        if base.contains("api-version=") {
            base.to_string()
        } else {
            format!("{base}?api-version={api_ver}")
        }
    } else {
        format!("{base}/chat/completions?api-version={api_ver}")
    };
    let mut headers = opts.custom_headers.clone();
    headers.push(("api-key".into(), endpoint_cfg.api_key.to_string()));
    stream_chat_completions_url(
        endpoint_cfg.client,
        &url,
        None,
        endpoint_cfg.model,
        system_prompt,
        turns,
        tools,
        opts,
        &headers,
        callbacks,
    )
    .await
}

pub async fn stream_openai_compat_with_headers(
    endpoint_cfg: ProviderEndpoint<'_>,
    system_prompt: &str,
    turns: &[ConversationTurn],
    tools: &[ToolSpec],
    opts: &GatewayTurnOptions,
    callbacks: &mut StreamCallbacks<'_>,
) -> AppResult<LlmTurnResult> {
    let base = openai_root(endpoint_cfg.base_url);
    let url = format!("{base}/chat/completions");
    let mut headers = opts.custom_headers.clone();
    if endpoint_cfg.provider_type == ProviderType::Openrouter {
        headers.push(("HTTP-Referer".into(), "https://opslink.local".into()));
        headers.push(("X-Title".into(), "OpsLink AI Copilot".into()));
    }
    if let Some(org) = opts.organization_id.as_deref().filter(|s| !s.trim().is_empty()) {
        headers.push(("OpenAI-Organization".into(), org.trim().to_string()));
    }
    let bearer = if endpoint_cfg.api_key.trim().is_empty() {
        None
    } else {
        Some(endpoint_cfg.api_key)
    };
    stream_chat_completions_url(
        endpoint_cfg.client,
        &url,
        bearer,
        endpoint_cfg.model,
        system_prompt,
        turns,
        tools,
        opts,
        &headers,
        callbacks,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn stream_chat_completions_url(
    client: &Client,
    url: &str,
    bearer_token: Option<&str>,
    model: &str,
    system_prompt: &str,
    turns: &[ConversationTurn],
    tools: &[ToolSpec],
    opts: &GatewayTurnOptions,
    extra_headers: &[(String, String)],
    callbacks: &mut StreamCallbacks<'_>,
) -> AppResult<LlmTurnResult> {
    let mut messages = vec![json!({ "role": "system", "content": system_prompt })];
    for t in turns {
        match t {
            ConversationTurn::User(text, attachments) => {
                if attachments.is_empty() {
                    messages.push(json!({ "role": "user", "content": text }));
                } else {
                    let mut parts = Vec::new();
                    if !text.is_empty() {
                        parts.push(json!({ "type": "text", "text": text }));
                    }
                    for a in attachments {
                        parts.push(a.part(crate::ai::attachments::Format::Chat));
                    }
                    messages.push(json!({ "role": "user", "content": parts }));
                }
            }
            ConversationTurn::Assistant {
                text, tool_calls, ..
            } => {
                let mut msg = json!({ "role": "assistant" });
                if !text.is_empty() {
                    msg["content"] = json!(text);
                } else {
                    msg["content"] = Value::Null;
                }
                if !tool_calls.is_empty() {
                    let tcs: Vec<Value> = tool_calls
                        .iter()
                        .map(|tc| {
                            json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": tc.arguments.to_string(),
                                }
                            })
                        })
                        .collect();
                    msg["tool_calls"] = json!(tcs);
                }
                messages.push(msg);
            }
            ConversationTurn::ToolResult {
                call_id,
                result_json,
                ..
            } => {
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": call_id,
                    "content": result_json.to_string(),
                }));
            }
        }
    }

    let is_reasoner = model.to_ascii_lowercase().contains("reasoner")
        || model.to_ascii_lowercase().contains("r1");
    let mut body = json!({
        "model": model,
        "stream": true,
        "stream_options": { "include_usage": true },
        "messages": messages,
    });
    if !is_reasoner {
        body["temperature"] = json!(0.2);
    }
    if opts.response_json_mode {
        body["response_format"] = json!({ "type": "json_object" });
    }
    if !tools.is_empty() {
        let tool_defs: Vec<Value> = tools
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    }
                })
            })
            .collect();
        body["tools"] = json!(tool_defs);
        body["tool_choice"] = json!("auto");
    }

    let mut req = client.post(url).header("content-type", "application/json");
    if let Some(tok) = bearer_token {
        req = req.bearer_auth(tok);
    }
    for (k, v) in extra_headers {
        req = req.header(k.as_str(), v.as_str());
    }

    let resp = req
        .json(&body)
        .send()
        .await
        .map_err(|e| AppError::Upstream(format!("Chat Completions request failed: {e}")))?;
    meter::response(&resp, "openai_compat/chat");

    if !resp.status().is_success() {
        let status = resp.status();
        let err_text = resp.text().await.unwrap_or_default();
        return Err(AppError::Upstream(format!(
            "Upstream API error ({status}): {}",
            truncate_err(&err_text)
        )));
    }

    let mut usage = (0u64, 0u64);
    let mut full_text = String::new();
    let mut tc_acc: BTreeMap<usize, (String, String, String)> = BTreeMap::new();

    let mut stream = resp.bytes_stream();
    let mut buf = String::new();

    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| AppError::Upstream(format!("Stream read error: {e}")))?;
        buf.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(nl) = buf.find('\n') {
            let line = buf[..nl].trim().to_string();
            buf.drain(..=nl);
            let Some(data) = line.strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data.is_empty() || data == "[DONE]" {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(data) else {
                continue;
            };
            if let Some(u) = v.get("usage") {
                meter::usage(u);
                let i = u.get("prompt_tokens").and_then(Value::as_u64).unwrap_or(0);
                let o = u
                    .get("completion_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if i > 0 || o > 0 {
                    usage = (i, o);
                }
            }
            if let Some(delta) = v.pointer("/choices/0/delta") {
                if let Some(rc) = delta.get("reasoning_content").and_then(Value::as_str)
                    && !rc.is_empty()
                {
                    (callbacks.on_reasoning)(rc.to_string());
                }
                if let Some(txt) = delta.get("content").and_then(Value::as_str)
                    && !txt.is_empty()
                {
                    full_text.push_str(txt);
                    (callbacks.on_text)(txt.to_string());
                }
                if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
                    for item in tcs {
                        let idx = item.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                        let entry = tc_acc.entry(idx).or_default();
                        if let Some(id) = item.get("id").and_then(Value::as_str)
                            && !id.is_empty()
                        {
                            entry.0 = id.to_string();
                        }
                        if let Some(name) = item.pointer("/function/name").and_then(Value::as_str) {
                            entry.1.push_str(name);
                        }
                        if let Some(args) =
                            item.pointer("/function/arguments").and_then(Value::as_str)
                        {
                            entry.2.push_str(args);
                        }
                    }
                }
            }
        }
    }

    let mut tool_calls = Vec::new();
    for (idx, (id, name, args_str)) in tc_acc {
        if name.is_empty() {
            continue;
        }
        let parsed = serde_json::from_str(&args_str).unwrap_or_else(|_| json!({}));
        let call_id = if id.is_empty() {
            format!("call_{idx}")
        } else {
            id
        };
        tool_calls.push(LlmToolCall::new(call_id, name, parsed));
    }

    Ok(LlmTurnResult {
        usage,
        images: Vec::new(),
        text: full_text,
        tool_calls,
        raw_gemini_parts: None,
        responses: None,
    })
}

// =============================================================================
// 4. Ollama Native API Adapter (`/api/chat` NDJSON streaming + Vision + Tools)
// =============================================================================

pub fn ollama_root(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    trimmed
        .strip_suffix("/v1")
        .or_else(|| trimmed.strip_suffix("/api/chat"))
        .or_else(|| trimmed.strip_suffix("/api/tags"))
        .unwrap_or(trimmed)
        .to_string()
}

pub async fn stream_ollama_turn(
    endpoint_cfg: ProviderEndpoint<'_>,
    system_prompt: &str,
    turns: &[ConversationTurn],
    tools: &[ToolSpec],
    opts: &GatewayTurnOptions,
    callbacks: &mut StreamCallbacks<'_>,
) -> AppResult<LlmTurnResult> {
    let root = ollama_root(endpoint_cfg.base_url);
    let url = format!("{root}/api/chat");

    let mut messages = vec![json!({ "role": "system", "content": system_prompt })];
    for t in turns {
        match t {
            ConversationTurn::User(text, attachments) => {
                let mut msg = json!({ "role": "user", "content": text });
                let imgs: Vec<&str> = attachments
                    .iter()
                    .filter(|a| a.mime.starts_with("image/"))
                    .map(|a| a.data.as_str())
                    .collect();
                if !imgs.is_empty() {
                    msg["images"] = json!(imgs);
                }
                messages.push(msg);
            }
            ConversationTurn::Assistant {
                text, tool_calls, ..
            } => {
                let mut msg = json!({ "role": "assistant", "content": text });
                if !tool_calls.is_empty() {
                    let tcs: Vec<Value> = tool_calls
                        .iter()
                        .map(|tc| {
                            json!({
                                "function": {
                                    "name": tc.name,
                                    "arguments": tc.arguments,
                                }
                            })
                        })
                        .collect();
                    msg["tool_calls"] = json!(tcs);
                }
                messages.push(msg);
            }
            ConversationTurn::ToolResult { result_json, .. } => {
                messages.push(json!({
                    "role": "tool",
                    "content": result_json.to_string(),
                }));
            }
        }
    }

    let mut body = json!({
        "model": endpoint_cfg.model,
        "stream": true,
        "messages": messages,
    });
    if !tools.is_empty() {
        let tool_defs: Vec<Value> = tools
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    }
                })
            })
            .collect();
        body["tools"] = json!(tool_defs);
    }

    let mut req = endpoint_cfg.client.post(&url).json(&body);
    for (k, v) in &opts.custom_headers {
        req = req.header(k.as_str(), v.as_str());
    }

    let resp = req
        .send()
        .await
        .map_err(|e| AppError::Upstream(format!("Ollama request failed: {e}")))?;
    meter::response(&resp, "ollama/chat");

    if !resp.status().is_success() {
        let status = resp.status();
        let err_text = resp.text().await.unwrap_or_default();
        return Err(AppError::Upstream(format!(
            "Ollama API error ({status}): {}",
            truncate_err(&err_text)
        )));
    }

    let mut usage = (0u64, 0u64);
    let mut full_text = String::new();
    let mut tool_calls = Vec::new();
    let mut stream = resp.bytes_stream();
    let mut buf = String::new();

    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| AppError::Upstream(format!("Ollama stream error: {e}")))?;
        buf.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(nl) = buf.find('\n') {
            let line = buf[..nl].trim().to_string();
            buf.drain(..=nl);
            if line.is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if let Some(msg) = v.get("message") {
                if let Some(th) = msg.get("thinking").and_then(Value::as_str)
                    && !th.is_empty()
                {
                    (callbacks.on_reasoning)(th.to_string());
                }
                if let Some(txt) = msg.get("content").and_then(Value::as_str)
                    && !txt.is_empty()
                {
                    full_text.push_str(txt);
                    (callbacks.on_text)(txt.to_string());
                }
                if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
                    for (idx, tc) in tcs.iter().enumerate() {
                        if let Some(name) = tc.pointer("/function/name").and_then(Value::as_str) {
                            let args = tc
                                .pointer("/function/arguments")
                                .cloned()
                                .unwrap_or_else(|| json!({}));
                            tool_calls.push(LlmToolCall::new(
                                format!("ollama_call_{idx}"),
                                name.to_string(),
                                args,
                            ));
                        }
                    }
                }
            }
            if v.get("done").and_then(Value::as_bool) == Some(true) {
                let i = v
                    .get("prompt_eval_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let o = v.get("eval_count").and_then(Value::as_u64).unwrap_or(0);
                usage = (i, o);
            }
        }
    }

    Ok(LlmTurnResult {
        usage,
        images: Vec::new(),
        text: full_text,
        tool_calls,
        raw_gemini_parts: None,
        responses: None,
    })
}
