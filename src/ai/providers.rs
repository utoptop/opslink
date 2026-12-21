#[path = "nexus.rs"]
pub(crate) mod nexus;
use std::collections::BTreeMap;

use super::meter;
use futures_util::StreamExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ai::attachments::{Attachment, Format, Upload, collect_image};
use crate::ai::tools::ToolSpec;
use crate::db::models::ProviderType;
use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientHistoryMessage {
    pub role: String, // "user" | "assistant"
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
    // Opaque protocol state, scoped to this call in the current tool loop.
    // Never put this in the arguments, tool events or stored chat history.
    google_signature: Option<GoogleSignature>,
}

impl LlmToolCall {
    pub fn new(id: String, name: String, arguments: Value) -> Self {
        Self {
            id,
            name,
            arguments,
            google_signature: None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct GoogleSignature(String);

impl std::fmt::Debug for GoogleSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[opaque signature]")
    }
}

// Keep the stateless Responses output for this tool loop only. It can include
// opaque encrypted reasoning items that belong before the function outputs.
#[derive(Clone, Serialize, Deserialize)]
pub struct ResponseReplay(Vec<Value>);
impl std::fmt::Debug for ResponseReplay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[responses tool context]")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ConversationTurn {
    User(String, Vec<Attachment>),
    Assistant {
        text: String,
        tool_calls: Vec<LlmToolCall>,
        /// Preserves exact raw Gemini `parts` (including `thoughtSignature`) for Gemini 2.5/3 tool turns.
        raw_gemini_parts: Option<Vec<Value>>,
        responses: Option<ResponseReplay>,
    },
    ToolResult {
        call_id: String,
        name: String,
        result_json: Value,
    },
}

#[derive(Debug, Clone)]
pub struct LlmTurnResult {
    pub usage: (u64, u64),
    pub images: Vec<Upload>,
    pub text: String,
    pub tool_calls: Vec<LlmToolCall>,
    pub raw_gemini_parts: Option<Vec<Value>>,
    pub responses: Option<ResponseReplay>,
}

#[derive(Clone, Copy)]
pub struct ProviderEndpoint<'a> {
    pub provider_type: ProviderType,
    pub client: &'a Client,
    pub base_url: &'a str,
    pub api_key: &'a str,
    pub model: &'a str,
}

/// Recursively strips JSON Schema keywords (such as `additionalProperties`) that Google Gemini's
/// native OpenAPI-subset `functionDeclarations.parameters` rejects with HTTP 400.
fn sanitize_gemini_schema(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if matches!(k.as_str(), "additionalProperties" | "$schema" | "default") {
                    continue;
                }
                out.insert(k.clone(), sanitize_gemini_schema(v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sanitize_gemini_schema).collect()),
        other => other.clone(),
    }
}

/// Calls Google Gemini native `streamGenerateContent?alt=sse` with Function Calling.
pub async fn stream_gemini_turn<F>(
    endpoint_cfg: ProviderEndpoint<'_>,
    system_prompt: &str,
    turns: &[ConversationTurn],
    tools: &[ToolSpec],
    mut on_text_delta: F,
) -> AppResult<LlmTurnResult>
where
    F: FnMut(String),
{
    let base = gemini_root(endpoint_cfg.base_url);
    let model_id = endpoint_cfg
        .model
        .trim()
        .strip_prefix("models/")
        .unwrap_or(endpoint_cfg.model.trim());
    let endpoint = format!("{base}/v1beta/models/{model_id}:streamGenerateContent?alt=sse");

    let contents = build_gemini_contents(turns);
    let function_declarations: Vec<Value> = tools
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "parameters": sanitize_gemini_schema(&t.parameters),
            })
        })
        .collect();

    let mut body = json!({
        "systemInstruction": {
            "parts": [{ "text": system_prompt }]
        },
        "contents": contents,
        "tools": [{
            "functionDeclarations": function_declarations
        }],
        "generationConfig": {
            "temperature": 0.2
        }
    });

    if tools.is_empty() {
        body.as_object_mut().unwrap().remove("tools");
        body.as_object_mut().unwrap().remove("tool_choice");
    }
    let resp = meter::tag(
        endpoint_cfg.client.post(&endpoint),
        endpoint_cfg.provider_type,
    )
    .header("x-goog-api-key", endpoint_cfg.api_key)
    .json(&body)
    .send()
    .await
    .map_err(|e| AppError::Upstream(format!("Gemini request failed: {e}")))?;
    meter::response(&resp, "gemini/generate");

    if !resp.status().is_success() {
        let status = resp.status();
        let err_text = resp.text().await.unwrap_or_default();
        if endpoint_cfg.provider_type == ProviderType::Nexus {
            return Err(AppError::Upstream(format!(
                "Nexus AI · Gemini · HTTP {status}"
            )));
        }
        return Err(AppError::Upstream(format!(
            "Gemini API error ({status}): {}",
            truncate_err(&err_text)
        )));
    }

    let mut usage = (0, 0);
    let mut full_text = String::new();
    let mut images = Vec::new();
    let mut tool_calls: Vec<LlmToolCall> = Vec::new();
    let mut raw_parts: Vec<Value> = Vec::new();
    let mut call_seq = 0usize;

    let mut stream = resp.bytes_stream();
    let mut line_buf = bytes::BytesMut::new();
    let mut streamed = 0usize;

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res
            .map_err(|e| AppError::Upstream(format!("Gemini SSE stream read error: {e}")))?;
        streamed = streamed.saturating_add(chunk.len());
        if streamed > 8 * 1024 * 1024 || line_buf.len() + chunk.len() > 4 * 1024 * 1024 {
            return Err(AppError::Upstream("Oversized SSE frame".into()));
        }
        line_buf.extend_from_slice(&chunk);
        while let Some(pos) = line_buf.iter().position(|b| *b == b'\n') {
            let raw = line_buf.split_to(pos + 1);
            let line = String::from_utf8_lossy(&raw);
            let line = line.trim();
            if let Some(payload) = line.strip_prefix("data:") {
                let data = payload.trim();
                collect_usage(data, &mut usage);
                if data.is_empty() || data == "[DONE]" {
                    continue;
                }
                if let Ok(parsed) = serde_json::from_str::<Value>(data)
                    && let Some(parts) = parsed
                        .pointer("/candidates/0/content/parts")
                        .and_then(Value::as_array)
                {
                    for part in parts {
                        // Skip internal thought summary text in visible output, while preserving raw part if needed.
                        let is_thought = part
                            .get("thought")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);

                        if !is_thought
                            && let Some(img) =
                                part.get("inlineData").or_else(|| part.get("inline_data"))
                            && let Some(mime) = img
                                .get("mimeType")
                                .or_else(|| img.get("mime_type"))
                                .and_then(Value::as_str)
                            && let Some(data) = img.get("data").and_then(Value::as_str)
                        {
                            collect_image(&mut images, mime, data)?;
                        } else if let Some(fc) = part.get("functionCall")
                            && let Some(name) = fc.get("name").and_then(Value::as_str)
                        {
                            call_seq += 1;
                            let args = fc.get("args").cloned().unwrap_or_else(|| json!({}));
                            tool_calls.push(LlmToolCall {
                                id: fc
                                    .get("id")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| format!("gemini_call_{call_seq}")),
                                name: name.to_string(),
                                arguments: args,
                                google_signature: None, // Native Gemini replays the raw parts.
                            });
                            raw_parts.push(part.clone());
                        } else if let Some(text) = part.get("text").and_then(Value::as_str) {
                            if !is_thought && !text.is_empty() {
                                full_text.push_str(text);
                                on_text_delta(text.to_string());
                            }
                            raw_parts.push(part.clone());
                        }
                    }
                }
            }
        }
    }

    Ok(LlmTurnResult {
        usage,
        images,
        text: full_text,
        tool_calls,
        raw_gemini_parts: (!raw_parts.is_empty()).then_some(raw_parts),
        responses: None,
    })
}

fn build_gemini_contents(turns: &[ConversationTurn]) -> Vec<Value> {
    let mut contents: Vec<Value> = Vec::new();
    let mut idx = 0usize;

    while idx < turns.len() {
        match &turns[idx] {
            ConversationTurn::User(text, files) => {
                let mut parts = vec![json!({"text":text})];
                parts.extend(files.iter().map(|f| f.part(Format::Gemini)));
                contents.push(json!({"role":"user","parts":parts}));
                idx += 1;
            }
            ConversationTurn::Assistant {
                text,
                tool_calls,
                raw_gemini_parts,
                ..
            } => {
                let parts = if let Some(raw) = raw_gemini_parts {
                    raw.clone()
                } else {
                    let mut p = Vec::new();
                    if !text.is_empty() {
                        p.push(json!({ "text": text }));
                    }
                    for tc in tool_calls {
                        p.push(json!({
                            "functionCall": {
                                "name": tc.name,
                                "args": tc.arguments,
                            }
                        }));
                    }
                    p
                };
                if !parts.is_empty() {
                    contents.push(json!({ "role": "model", "parts": parts }));
                }
                idx += 1;
            }
            ConversationTurn::ToolResult { .. } => {
                let previous = idx.checked_sub(1).and_then(|i| turns.get(i));
                // Group consecutive tool results into one Gemini user turn of functionResponse parts.
                let mut parts = Vec::new();
                while idx < turns.len() {
                    if let ConversationTurn::ToolResult {
                        name,
                        result_json,
                        call_id,
                    } = &turns[idx]
                    {
                        let mut response = json!({"name":name,"response":{"result":result_json}});
                        if let Some(ConversationTurn::Assistant {
                            raw_gemini_parts: Some(original),
                            ..
                        }) = previous
                            && original
                                .iter()
                                .any(|part| part["functionCall"]["id"] == *call_id)
                        {
                            response["id"] = json!(call_id);
                        }
                        parts.push(json!({"functionResponse":response}));
                        idx += 1;
                    } else {
                        break;
                    }
                }
                contents.push(json!({ "role": "user", "parts": parts }));
            }
        }
    }
    contents
}

fn is_openai_reasoning_model(model: &str) -> bool {
    let lower = model.trim().to_ascii_lowercase();
    lower.starts_with("o1")
        || lower.starts_with("o3")
        || lower.starts_with("o4")
        || lower.starts_with("gpt-5")
        || lower.starts_with("gpt-6")
        || lower.contains("reasoning")
}

pub fn gemini_root(base: &str) -> &str {
    let base = base.trim().trim_end_matches('/');
    base.strip_suffix("/v1beta/models")
        .or_else(|| base.strip_suffix("/v1beta"))
        .unwrap_or(base)
}

pub fn openai_root(base: &str) -> &str {
    let base = base.trim().trim_end_matches('/');
    let root = ["/chat/completions", "/responses", "/models"]
        .iter()
        .find_map(|p| base.strip_suffix(p))
        .unwrap_or(base);
    if root.eq_ignore_ascii_case("https://api.openai.com") {
        "https://api.openai.com/v1"
    } else {
        root
    }
}
fn resolve_openai_urls(base_url: &str) -> (String, String) {
    let root = openai_root(base_url);
    (
        format!("{root}/chat/completions"),
        format!("{root}/responses"),
    )
}

#[test]
fn canonical_api_routes() {
    for tail in ["", "/", "/chat/completions", "/responses/", "/models"] {
        let url = format!("http://127.0.0.1:36885/v1{tail}");
        assert_eq!(openai_root(&url), "http://127.0.0.1:36885/v1");
        assert_eq!(
            resolve_openai_urls(&url).1,
            "http://127.0.0.1:36885/v1/responses"
        );
    }
    assert_eq!(
        gemini_root("https://example.com/gateway/v1beta/models/"),
        "https://example.com/gateway"
    );
}

// The same Nexus provider may expose both GPT and Gemini. Route the selected
// model, including Nexus aliases, instead of changing the provider's base URL.
fn nexus_responses_model(model: &str) -> bool {
    let name = model
        .split('@')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    ["gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.2-astra"]
        .iter()
        .any(|family| {
            name == *family
                || name
                    .strip_prefix(family)
                    .is_some_and(|tail| tail.starts_with('-'))
        })
}

/// OpenAI-compatible streaming, with per-model protocol selection and explicit
/// parameter rejection handling before any streamed output is accepted.
pub async fn stream_openai_turn<F>(
    endpoint_cfg: ProviderEndpoint<'_>,
    system_prompt: &str,
    turns: &[ConversationTurn],
    tools: &[ToolSpec],
    mut on_text_delta: F,
) -> AppResult<LlmTurnResult>
where
    F: FnMut(String),
{
    let mut tools = tools;
    let base_trimmed = endpoint_cfg.base_url.trim().trim_end_matches('/');
    let (mut chat_url, mut responses_url) = resolve_openai_urls(base_trimmed);
    let mut can_respond = true;
    let mut needs_responses = false;
    let mut native_chat = false;
    let mut stream_chat = true;
    if endpoint_cfg.provider_type == ProviderType::Nexus {
        let base = openai_root(base_trimmed);
        let root = base.strip_suffix("/v1").unwrap_or(base);
        let model = nexus::lookup(endpoint_cfg, root).await?;
        let routes = &model["native_routes"];
        if model["capabilities"]["streaming"] == false {
            if !routes["chat"].is_string() {
                return Err(AppError::BadRequest(
                    "Nexus AI 模型不支持流式对话，请切换模型".into(),
                ));
            }
            stream_chat = false;
        }
        if turns.iter().any(|t|matches!(t,ConversationTurn::User(_,f) if f.iter().any(|a|model["capabilities"][if a.mime=="application/pdf"{"file_input"}else{"vision"}]==false))){return Err(AppError::BadRequest("Nexus AI 模型不支持本次附件类型".into()))}
        if let Some(unified) = model["unified_routes"].as_array()
            && routes.as_object().is_none_or(|m| {
                !["generate", "messages", "chat", "responses"]
                    .iter()
                    .any(|k| m.contains_key(*k))
            })
        {
            can_respond = unified.contains(&json!("responses"));
            needs_responses = can_respond && !unified.contains(&json!("chat"));
            if !can_respond && !unified.contains(&json!("chat")) {
                return Err(AppError::BadRequest("Nexus AI 未授权可用对话端点".into()));
            }
        }
        if model["capabilities"]["function_calling"] == false
            && tools
                .iter()
                .any(|t| !crate::ai::context::USAGE.contains(&t.name))
        {
            return Err(AppError::BadRequest(
                "Nexus AI 模型不支持工具，运维任务请切换模型".into(),
            ));
        }
        if model["capabilities"]["function_calling"] == false {
            tools = &[];
        }
        match model["native_protocol"].as_str() {
            Some("gemini") if routes["generate"].is_string() => {
                if !endpoint_cfg
                    .model
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-@".contains(&b))
                {
                    return Err(AppError::BadRequest("Invalid Google ID".into()));
                }
                let g = format!("{root}/google");
                return stream_gemini_turn(
                    ProviderEndpoint {
                        base_url: &g,
                        ..endpoint_cfg
                    },
                    system_prompt,
                    turns,
                    tools,
                    on_text_delta,
                )
                .await;
            }
            Some("anthropic") if routes["messages"].is_string() => {
                return nexus::claude(
                    endpoint_cfg,
                    root,
                    system_prompt,
                    turns,
                    tools,
                    on_text_delta,
                )
                .await;
            }
            Some(kind @ ("openai" | "deepseek"))
                if routes["chat"].is_string() || routes["responses"].is_string() =>
            {
                native_chat = routes["chat"].is_string();
                can_respond = kind == "openai" && routes["responses"].is_string();
                needs_responses = can_respond
                    && (!native_chat || model["native_endpoint"] == routes["responses"]);
                chat_url = format!("{root}/{kind}/v1/chat/completions");
                responses_url = format!("{root}/openai/v1/responses");
            }
            _ => {}
        }
    }

    let nexus = endpoint_cfg.provider_type == ProviderType::Nexus;
    let continuing_responses = turns.iter().any(|turn| {
        matches!(
            turn,
            ConversationTurn::Assistant {
                responses: Some(_),
                ..
            }
        )
    });
    if continuing_responses && !can_respond {
        return Err(AppError::BadRequest("Responses 对话权限已变化".into()));
    }
    if needs_responses
        || (can_respond && base_trimmed.ends_with("/responses"))
        || continuing_responses
        || (nexus
            && can_respond
            && stream_chat
            && !tools.is_empty()
            && nexus_responses_model(endpoint_cfg.model))
    {
        return stream_openai_responses_turn(
            endpoint_cfg,
            &responses_url,
            system_prompt,
            turns,
            tools,
            &mut on_text_delta,
        )
        .await;
    }

    let messages = build_openai_messages(system_prompt, turns);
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

    let mut include_temp = !is_openai_reasoning_model(endpoint_cfg.model);
    let mut force_reasoning_none = false;

    let mut include_usage = native_chat && stream_chat;
    for attempt in 0..3 {
        let mut body = json!({
            "model": endpoint_cfg.model,
            "stream": stream_chat,
            "messages": messages,
            "tools": tool_defs,
            "tool_choice": "auto",
        });
        if include_usage {
            body["stream_options"] = json!({"include_usage":true});
        }
        if let Some(obj) = body.as_object_mut() {
            if tools.is_empty() {
                obj.remove("tools");
                obj.remove("tool_choice");
            }
            if include_temp {
                obj.insert("temperature".to_string(), json!(0.2));
            }
            if force_reasoning_none {
                obj.insert("reasoning_effort".to_string(), json!("none"));
            }
        }

        let resp = meter::tag(
            endpoint_cfg.client.post(&chat_url),
            endpoint_cfg.provider_type,
        )
        .bearer_auth(endpoint_cfg.api_key)
        .json(&body)
        .send()
        .await
        .map_err(|e| AppError::Upstream(format!("OpenAI request failed: {e}")))?;
        meter::response(&resp, "openai/chat");

        if resp.status().is_success() {
            return parse_openai_chat_sse(resp, &mut on_text_delta).await;
        }

        let status = resp.status();
        let err_text = resp.text().await.unwrap_or_default();
        let err_lower = err_text.to_ascii_lowercase();

        if status.as_u16() == 400 && attempt < 2 {
            // Case 1: Model requires `/v1/responses` or `reasoning_effort: "none"` to use function tools!
            let code = serde_json::from_str::<Value>(&err_text)
                .ok()
                .and_then(|e| e["error"]["code"].as_str().map(str::to_owned));
            // Native Nexus responses retain provider error envelopes. Retry only
            // explicit parameter rejections before any response content was read.
            let native_error = serde_json::from_str::<Value>(&err_text).unwrap_or_default();
            let param = native_error["error"]["param"].as_str().unwrap_or_default();
            let message = native_error["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .to_lowercase();
            if include_usage
                && (code.as_deref() == Some("upstream_stream_options")
                    || param == "stream_options"
                    || message.contains("stream_options"))
            {
                include_usage = false;
                continue;
            }
            let reasoning_conflict = if nexus {
                (matches!(
                    code.as_deref(),
                    Some("upstream_reasoning_tools" | "upstream_reasoning_effort")
                ) || native_chat
                    && (param == "reasoning_effort" || message.contains("reasoning_effort"))
                    && message.contains("tool")
                    && message.contains("responses"))
                    && !tools.is_empty()
                    && can_respond
            } else {
                err_lower.contains("reasoning_effort")
            };
            if reasoning_conflict && !force_reasoning_none {
                tracing::info!(
                    model = endpoint_cfg.model,
                    "OpenAI /chat/completions rejected tools with reasoning_effort; trying /responses first"
                );
                match stream_openai_responses_turn(
                    endpoint_cfg,
                    &responses_url,
                    system_prompt,
                    turns,
                    tools,
                    &mut on_text_delta,
                )
                .await
                {
                    Ok(res) => return Ok(res),
                    Err(resp_err) => {
                        // Never resend a partially streamed response or a rejected
                        // Nexus request using another reasoning mode.
                        if nexus
                            || !matches!(&resp_err, AppError::Upstream(m)
                            if m.starts_with("OpenAI Responses API error (404 ") || m.starts_with("OpenAI Responses API error (405 "))
                        {
                            return Err(resp_err);
                        }
                        tracing::warn!(
                            model = endpoint_cfg.model,
                            error = %resp_err,
                            "/responses fallback failed; retrying /chat/completions with reasoning_effort=none"
                        );
                        force_reasoning_none = true;
                        include_temp = false;
                        continue;
                    }
                }
            }

            // Case 2: Reasoning model rejected custom `temperature` parameter.
            let temperature_rejected = if nexus {
                code.as_deref() == Some("upstream_temperature")
                    || (native_chat && (param == "temperature" || message.contains("temperature")))
            } else {
                err_lower.contains("temperature")
            };
            if temperature_rejected && include_temp {
                include_temp = false;
                continue;
            }
        }

        if status.as_u16() == 400 && endpoint_cfg.provider_type == ProviderType::Nexus {
            return Err(nexus_bad_request(
                endpoint_cfg.model,
                "chat/completions",
                turns,
                &err_text,
            ));
        }
        if nexus {
            return Err(AppError::Upstream(format!(
                "Nexus AI · chat · HTTP {status}"
            )));
        }
        return Err(AppError::Upstream(format!(
            "OpenAI API error ({status}): {}",
            truncate_err(&err_text)
        )));
    }

    Err(AppError::Upstream(
        "OpenAI request failed after compatibility retries".to_string(),
    ))
}

// Prefer the gateway's allowlisted classification. Older Nexus releases mask
// all parameters, so only the observable request stage is reliable for them.
fn nexus_bad_request(model: &str, api: &str, turns: &[ConversationTurn], body: &str) -> AppError {
    let stage = if matches!(turns.last(), Some(ConversationTurn::ToolResult { .. })) {
        "工具结果回传"
    } else {
        "本轮首次请求"
    };
    let detail = serde_json::from_str::<Value>(body).unwrap_or(Value::Null);
    let hint = match detail["error"]["code"].as_str().unwrap_or_default() {
        "upstream_reasoning_tools" => "上游拒绝当前推理模式与工具组合，请使用 Responses 接口。",
        "upstream_reasoning_effort" => "上游不支持当前推理强度。",
        "upstream_stream_options" => "上游不支持流式用量参数，请检查 Nexus AI 的流式用量设置。",
        "upstream_temperature" => "上游不支持当前 temperature 参数。",
        "upstream_tool_choice" => "上游不支持当前工具选择方式。",
        "upstream_tools" => "上游拒绝工具定义，请检查模型工具能力及参数结构。",
        "upstream_messages" => "上游拒绝消息格式，请检查历史消息及附件。",
        "upstream_reasoning_state" => "上游要求回传完整的推理步骤。",
        "missing_thought_signature" => "上游要求回传工具调用签名。",
        "context_length_exceeded" => "上下文超出模型限制，请缩短会话或减少附件。",
        _ if body.contains("上游拒绝请求") => {
            "上游拒绝请求，网关未提供具体参数。请核对模型支持的接口和工具能力。"
        }
        _ => "网关拒绝请求，请核对模型、接口及请求参数。",
    };
    AppError::Upstream(format!(
        "Nexus AI · {model} · /v1/{api} · HTTP 400 · {stage} · {hint}"
    ))
}

#[derive(Default)]
struct ChatCallDelta {
    id: String,
    name: String,
    arguments: String,
    google_signature: Option<GoogleSignature>,
}

fn merge_chat_calls(calls: &mut BTreeMap<usize, ChatCallDelta>, fragments: &[Value]) {
    for (position, tc) in fragments.iter().enumerate() {
        let id = tc["id"].as_str().unwrap_or_default();
        let index = tc["index"].as_u64().map(|v| v as usize).unwrap_or_else(|| {
            // Gemini's compatibility endpoint can omit index, even for parallel
            // calls. Keep a stable slot per ID across successive SSE events.
            if !id.is_empty() {
                if let Some((&slot, _)) = calls.iter().find(|(_, call)| call.id == id) {
                    return slot;
                }
                let mut slot = position;
                while calls.get(&slot).is_some_and(|call| !call.id.is_empty()) {
                    slot += 1;
                }
                return slot;
            }
            position
        });
        let call = calls.entry(index).or_default();
        if call.id != id {
            call.id.push_str(id);
        }
        if let Some(name) = tc.pointer("/function/name").and_then(Value::as_str) {
            call.name.push_str(name);
        }
        if let Some(args) = tc.pointer("/function/arguments").and_then(Value::as_str) {
            call.arguments.push_str(args);
        }
        if let Some(signature) = tc
            .pointer("/extra_content/google/thought_signature")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            call.google_signature = Some(GoogleSignature(signature.to_owned()));
        }
    }
}

async fn parse_openai_chat_sse<F>(
    resp: reqwest::Response,
    on_text_delta: &mut F,
) -> AppResult<LlmTurnResult>
where
    F: FnMut(String),
{
    let mut usage = (0, 0);
    let mut full_text = String::new();
    let mut images = Vec::new();
    // Assemble streamed delta tool calls keyed by index.
    let mut partial_calls = BTreeMap::new();

    let json_body = resp
        .headers()
        .get("content-type")
        .and_then(|s| s.to_str().ok())
        .is_some_and(|s| s.starts_with("application/json"));
    let mut stream = resp.bytes_stream();
    let mut line_buf = bytes::BytesMut::new();
    let mut streamed = 0usize;

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res
            .map_err(|e| AppError::Upstream(format!("OpenAI SSE stream read error: {e}")))?;
        streamed = streamed.saturating_add(chunk.len());
        if streamed > 8 * 1024 * 1024 || line_buf.len() + chunk.len() > 4 * 1024 * 1024 {
            return Err(AppError::Upstream("Oversized SSE frame".into()));
        }
        line_buf.extend_from_slice(&chunk);
        if json_body {
            continue;
        }
        while let Some(pos) = line_buf.iter().position(|b| *b == b'\n') {
            let raw = line_buf.split_to(pos + 1);
            let line = String::from_utf8_lossy(&raw);
            let line = line.trim();
            if let Some(payload) = line.strip_prefix("data:") {
                let data = payload.trim();
                collect_usage(data, &mut usage);
                if data.is_empty() || data == "[DONE]" {
                    continue;
                }
                if let Ok(parsed) = serde_json::from_str::<Value>(data)
                    && let Some(delta) = parsed.pointer("/choices/0/delta")
                {
                    if let Some(content) = delta.get("content").and_then(Value::as_str)
                        && !content.is_empty()
                    {
                        full_text.push_str(content);
                        on_text_delta(content.to_string());
                    }

                    if let Some(parts) = delta.get("images").and_then(Value::as_array) {
                        for part in parts {
                            if let Some((mime, data)) = part
                                .pointer("/image_url/url")
                                .and_then(Value::as_str)
                                .and_then(|s| s.strip_prefix("data:"))
                                .and_then(|s| s.split_once(";base64,"))
                            {
                                collect_image(&mut images, mime, data)?;
                            }
                        }
                    }
                    if let Some(tc_arr) = delta.get("tool_calls").and_then(Value::as_array) {
                        merge_chat_calls(&mut partial_calls, tc_arr);
                    }
                }
            }
        }
    }

    if json_body {
        let v: Value = serde_json::from_slice(&line_buf)
            .map_err(|_| AppError::Upstream("Invalid chat response".into()))?;
        collect_usage(&v.to_string(), &mut usage);
        let msg = &v["choices"][0]["message"];
        if let Some(s) = msg["content"].as_str() {
            full_text = s.to_owned();
            on_text_delta(full_text.clone());
        }
        if let Some(a) = msg["tool_calls"].as_array() {
            merge_chat_calls(&mut partial_calls, a)
        }
    }
    let mut tool_calls = Vec::new();
    for (
        idx,
        ChatCallDelta {
            id,
            name,
            arguments: args_str,
            google_signature,
        },
    ) in partial_calls
    {
        if name.is_empty() || id.is_empty() {
            return Err(AppError::Upstream(format!(
                "Incomplete tool call at index {idx}"
            )));
        }
        let call_id = id;
        let arguments: Value = serde_json::from_str(&args_str)
            .map_err(|_| AppError::Upstream("Invalid tool arguments".into()))?;
        tool_calls.push(LlmToolCall {
            id: call_id,
            name,
            arguments,
            google_signature,
        });
    }

    Ok(LlmTurnResult {
        usage,
        images,
        text: full_text,
        tool_calls,
        raw_gemini_parts: None,
        responses: None,
    })
}

/// Calls OpenAI modern `/v1/responses` API with SSE streaming & Function Tools (preserves full
/// reasoning capability on models such as `gpt-6.3-astra`, `gpt-5*`, `o3`, `o4-mini`).
async fn stream_openai_responses_turn<F>(
    endpoint_cfg: ProviderEndpoint<'_>,
    responses_url: &str,
    system_prompt: &str,
    turns: &[ConversationTurn],
    tools: &[ToolSpec],
    on_text_delta: &mut F,
) -> AppResult<LlmTurnResult>
where
    F: FnMut(String),
{
    let input = build_openai_responses_input(turns);
    let tool_defs: Vec<Value> = tools
        .iter()
        .map(|t| {
            json!({
                "type": "function",
                "name": t.name,
                "description": t.description,
                "parameters": t.parameters,
            })
        })
        .collect();

    let mut body = json!({
        "model": endpoint_cfg.model,
        "stream": true,
        "instructions": system_prompt,
        "input": input,
        "tools": tool_defs,
        "tool_choice": "auto",
    });

    if endpoint_cfg.provider_type == ProviderType::Nexus {
        body["store"] = json!(false);
    }
    if tools.is_empty() {
        body.as_object_mut().unwrap().remove("tools");
        body.as_object_mut().unwrap().remove("tool_choice");
    }
    let resp = meter::tag(
        endpoint_cfg.client.post(responses_url),
        endpoint_cfg.provider_type,
    )
    .bearer_auth(endpoint_cfg.api_key)
    .json(&body)
    .send()
    .await
    .map_err(|e| AppError::Upstream(format!("OpenAI Responses request failed: {e}")))?;
    meter::response(&resp, "openai/responses");

    if !resp.status().is_success() {
        let status = resp.status();
        let err_text = resp.text().await.unwrap_or_default();
        if status.as_u16() == 400 && endpoint_cfg.provider_type == ProviderType::Nexus {
            return Err(nexus_bad_request(
                endpoint_cfg.model,
                "responses",
                turns,
                &err_text,
            ));
        }
        if endpoint_cfg.provider_type == ProviderType::Nexus {
            return Err(AppError::Upstream(format!(
                "Nexus AI · responses · HTTP {status}"
            )));
        }
        return Err(AppError::Upstream(format!(
            "OpenAI Responses API error ({status}): {}",
            truncate_err(&err_text)
        )));
    }

    let mut usage = (0, 0);
    let mut full_text = String::new();
    let mut images = Vec::new();
    let mut replay = BTreeMap::<usize, Value>::new();
    // Keyed by output_index -> (call_id, name, arguments_json)
    let mut partial_calls: BTreeMap<usize, (String, String, String)> = BTreeMap::new();
    let mut item_id_to_idx: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();

    let mut stream = resp.bytes_stream();
    let mut line_buf = bytes::BytesMut::new();
    let mut streamed = 0usize;

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res
            .map_err(|e| AppError::Upstream(format!("OpenAI Responses SSE read error: {e}")))?;
        streamed = streamed.saturating_add(chunk.len());
        if streamed > 8 * 1024 * 1024 || line_buf.len() + chunk.len() > 4 * 1024 * 1024 {
            return Err(AppError::Upstream("Oversized SSE frame".into()));
        }
        line_buf.extend_from_slice(&chunk);
        while let Some(pos) = line_buf.iter().position(|b| *b == b'\n') {
            let raw = line_buf.split_to(pos + 1);
            let line = String::from_utf8_lossy(&raw);
            let line = line.trim();
            if let Some(payload) = line.strip_prefix("data:") {
                let data = payload.trim();
                collect_usage(data, &mut usage);
                if data.is_empty() || data == "[DONE]" {
                    continue;
                }
                let Ok(parsed) = serde_json::from_str::<Value>(data) else {
                    continue;
                };
                let ev_type = parsed.get("type").and_then(Value::as_str).unwrap_or("");
                match ev_type {
                    "response.output_text.delta" => {
                        if let Some(delta) = parsed.get("delta").and_then(Value::as_str)
                            && !delta.is_empty()
                        {
                            full_text.push_str(delta);
                            on_text_delta(delta.to_string());
                        }
                    }
                    "response.output_item.added" => {
                        let idx = parsed
                            .get("output_index")
                            .and_then(Value::as_u64)
                            .unwrap_or(0) as usize;
                        if let Some(item) = parsed.get("item")
                            && item.get("type").and_then(Value::as_str) == Some("function_call")
                        {
                            let call_id = item
                                .get("call_id")
                                .or_else(|| item.get("id"))
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let name = item
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let args = item
                                .get("arguments")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            if let Some(item_id) = item.get("id").and_then(Value::as_str) {
                                item_id_to_idx.insert(item_id.to_string(), idx);
                            }
                            partial_calls.insert(idx, (call_id, name, args));
                        }
                    }
                    "response.function_call_arguments.delta" => {
                        let idx = parsed
                            .get("output_index")
                            .and_then(Value::as_u64)
                            .map(|n| n as usize)
                            .or_else(|| {
                                parsed
                                    .get("item_id")
                                    .and_then(Value::as_str)
                                    .and_then(|id| item_id_to_idx.get(id).copied())
                            })
                            .unwrap_or(0);
                        if let Some(delta) = parsed.get("delta").and_then(Value::as_str) {
                            let entry = partial_calls
                                .entry(idx)
                                .or_insert_with(|| (String::new(), String::new(), String::new()));
                            entry.2.push_str(delta);
                        }
                    }
                    "response.function_call_arguments.done" => {
                        let idx = parsed
                            .get("output_index")
                            .and_then(Value::as_u64)
                            .map(|n| n as usize)
                            .or_else(|| {
                                parsed
                                    .get("item_id")
                                    .and_then(Value::as_str)
                                    .and_then(|id| item_id_to_idx.get(id).copied())
                            })
                            .unwrap_or(0);
                        if let Some(args) = parsed.get("arguments").and_then(Value::as_str) {
                            let entry = partial_calls
                                .entry(idx)
                                .or_insert_with(|| (String::new(), String::new(), String::new()));
                            entry.2 = args.to_string();
                        }
                    }
                    "response.completed" => {
                        if let Some(output) =
                            parsed.pointer("/response/output").and_then(Value::as_array)
                        {
                            for (idx, item) in output.iter().enumerate() {
                                retain_response_item(&mut replay, idx, item);
                            }
                        }
                    }
                    "response.output_item.done" => {
                        if let Some(idx) = parsed["output_index"].as_u64() {
                            retain_response_item(&mut replay, idx as usize, &parsed["item"]);
                        }
                        if parsed.pointer("/item/type").and_then(Value::as_str)
                            == Some("image_generation_call")
                            && let Some(data) =
                                parsed.pointer("/item/result").and_then(Value::as_str)
                        {
                            let mime = match parsed
                                .pointer("/item/output_format")
                                .and_then(Value::as_str)
                            {
                                Some("jpeg") => "image/jpeg",
                                Some("webp") => "image/webp",
                                _ => "image/png",
                            };
                            collect_image(&mut images, mime, data)?;
                        }
                        let idx = parsed
                            .get("output_index")
                            .and_then(Value::as_u64)
                            .unwrap_or(0) as usize;
                        if let Some(item) = parsed.get("item")
                            && item.get("type").and_then(Value::as_str) == Some("function_call")
                        {
                            let entry = partial_calls
                                .entry(idx)
                                .or_insert_with(|| (String::new(), String::new(), String::new()));
                            if let Some(cid) = item
                                .get("call_id")
                                .or_else(|| item.get("id"))
                                .and_then(Value::as_str)
                                && !cid.is_empty()
                            {
                                entry.0 = cid.to_string();
                            }
                            if let Some(n) = item.get("name").and_then(Value::as_str)
                                && !n.is_empty()
                            {
                                entry.1 = n.to_string();
                            }
                            if let Some(a) = item.get("arguments").and_then(Value::as_str)
                                && !a.is_empty()
                            {
                                entry.2 = a.to_string();
                            }
                        }
                    }
                    "response.failed" | "error" => {
                        let msg = parsed
                            .pointer("/response/error/message")
                            .or_else(|| parsed.pointer("/error/message"))
                            .or_else(|| parsed.get("message"))
                            .and_then(Value::as_str)
                            .unwrap_or("OpenAI Responses stream failed");
                        return Err(AppError::Upstream(format!("OpenAI API error: {msg}")));
                    }
                    _ => {}
                }
            }
        }
    }

    for (&idx, item) in &replay {
        if item["type"] == "function_call"
            && let (Some(id), Some(name), Some(args)) = (
                item["call_id"].as_str(),
                item["name"].as_str(),
                item["arguments"].as_str(),
            )
        {
            partial_calls.insert(idx, (id.to_owned(), name.to_owned(), args.to_owned()));
        }
    }
    let mut tool_calls = Vec::new();
    for (idx, (id, name, args_str)) in partial_calls {
        if name.is_empty() || id.is_empty() {
            return Err(AppError::Upstream(format!(
                "Incomplete tool call at index {idx}"
            )));
        }
        let call_id = id;
        let arguments: Value = serde_json::from_str(&args_str)
            .map_err(|_| AppError::Upstream("Invalid tool arguments".into()))?;
        tool_calls.push(LlmToolCall {
            id: call_id,
            name,
            arguments,
            google_signature: None,
        });
    }

    Ok(LlmTurnResult {
        usage,
        images,
        text: full_text,
        tool_calls,
        raw_gemini_parts: None,
        responses: Some(ResponseReplay(replay.into_values().collect())),
    })
}

fn retain_response_item(replay: &mut BTreeMap<usize, Value>, idx: usize, item: &Value) {
    // Replay only provider-issued reasoning, assistant messages and function
    // calls. Never accept additional user, system or function outputs here.
    let keep = match item["type"].as_str() {
        Some("reasoning") => item["encrypted_content"].is_string(),
        Some("message") => item["role"] == "assistant",
        Some("function_call") => ["call_id", "name", "arguments"]
            .iter()
            .all(|k| item[*k].as_str().is_some_and(|s| !s.is_empty())),
        _ => false,
    };
    if keep {
        replay.insert(idx, item.clone());
    }
}

fn build_openai_responses_input(turns: &[ConversationTurn]) -> Vec<Value> {
    let mut items = Vec::new();
    for turn in turns {
        match turn {
            ConversationTurn::User(text, files) => {
                let content = if files.is_empty() {
                    json!(text)
                } else {
                    let mut parts = vec![json!({"type":"input_text","text":text})];
                    parts.extend(files.iter().map(|f| f.part(Format::Responses)));
                    Value::Array(parts)
                };
                items.push(json!({ "role": "user", "content": content }));
            }
            ConversationTurn::Assistant {
                text,
                tool_calls,
                responses,
                ..
            } => {
                if let Some(ResponseReplay(output)) = responses
                    && !tool_calls.is_empty()
                    && output
                        .iter()
                        .filter(|i| i["type"] == "function_call")
                        .map(|i| i["call_id"].as_str())
                        .eq(tool_calls.iter().map(|tc| Some(tc.id.as_str())))
                {
                    items.extend(output.iter().cloned());
                    continue;
                }
                if !text.is_empty() {
                    items.push(json!({ "role": "assistant", "content": text }));
                }
                for tc in tool_calls {
                    items.push(json!({
                        "type": "function_call",
                        "call_id": tc.id,
                        "name": tc.name,
                        "arguments": tc.arguments.to_string(),
                    }));
                }
            }
            ConversationTurn::ToolResult {
                call_id,
                result_json,
                ..
            } => {
                items.push(json!({
                    "type": "function_call_output",
                    "call_id": call_id,
                    "output": result_json.to_string(),
                }));
            }
        }
    }
    items
}

fn build_openai_messages(system_prompt: &str, turns: &[ConversationTurn]) -> Vec<Value> {
    let mut messages = vec![json!({ "role": "system", "content": system_prompt })];

    for turn in turns {
        match turn {
            ConversationTurn::User(text, files) => {
                let content = if files.is_empty() {
                    json!(text)
                } else {
                    let mut parts = vec![json!({"type":"text","text":text})];
                    parts.extend(files.iter().map(|f| f.part(Format::Chat)));
                    Value::Array(parts)
                };
                messages.push(json!({ "role": "user", "content": content }));
            }
            ConversationTurn::Assistant {
                text, tool_calls, ..
            } => {
                if tool_calls.is_empty() {
                    messages.push(json!({ "role": "assistant", "content": text }));
                } else {
                    let calls: Vec<Value> = tool_calls
                        .iter()
                        .map(|tc| {
                            let mut call = json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": tc.arguments.to_string(),
                                }
                            });
                            // Preserve the signature on its original tool call only.
                            if let Some(sig) = &tc.google_signature {
                                call["extra_content"] =
                                    json!({"google":{"thought_signature":sig.0}});
                            }
                            call
                        })
                        .collect();
                    let content_val = if text.is_empty() {
                        Value::Null
                    } else {
                        Value::String(text.clone())
                    };
                    messages.push(json!({
                        "role": "assistant",
                        "content": content_val,
                        "tool_calls": calls,
                    }));
                }
            }
            ConversationTurn::ToolResult {
                call_id,
                name,
                result_json,
            } => {
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": call_id,
                    "name": name,
                    "content": result_json.to_string(),
                }));
            }
        }
    }

    messages
}

fn truncate_err(s: &str) -> String {
    s.trim().chars().take(400).collect()
}

fn collect_usage(data: &str, usage: &mut (u64, u64)) {
    if (data.contains("usage") || data.contains("token_count"))
        && let Ok(event) = serde_json::from_str::<Value>(data)
    {
        if let Some(u) = event
            .pointer("/response/usage")
            .or_else(|| event.get("usage"))
            .or_else(|| event.get("usageMetadata"))
        {
            meter::usage(u);
        }
        for (field, out) in [
            (
                [
                    "/usage/prompt_tokens",
                    "/response/usage/input_tokens",
                    "/usageMetadata/promptTokenCount",
                ],
                &mut usage.0,
            ),
            (
                [
                    "/usage/completion_tokens",
                    "/response/usage/output_tokens",
                    "/usageMetadata/candidatesTokenCount",
                ],
                &mut usage.1,
            ),
        ] {
            if let Some(v) = field
                .iter()
                .find_map(|k| event.pointer(k).and_then(Value::as_u64))
            {
                *out = v
            }
        }
        if let Some(total) = event
            .pointer("/usageMetadata/totalTokenCount")
            .and_then(Value::as_u64)
            && total >= usage.0
            && usage.0 > 0
        {
            usage.1 = total - usage.0;
        }
    }
}

#[cfg(test)]
mod chat_tool_tests {
    use super::*;

    async fn streamed_calls(deltas: Vec<Value>) -> Vec<LlmToolCall> {
        let mut frames = String::new();
        for calls in deltas {
            let data = json!({"choices":[{"delta":{"tool_calls":calls}}]});
            frames.push_str(&format!("data: {data}\n\n"));
        }
        frames.push_str("data: [DONE]\n\n");
        // Cut through JSON strings and signature bytes, independently of SSE boundaries.
        let chunks: Vec<_> = frames
            .as_bytes()
            .chunks(11)
            .map(|s| Ok::<_, std::io::Error>(s.to_vec()))
            .collect();
        let resp = axum::http::Response::new(reqwest::Body::wrap_stream(
            futures_util::stream::iter(chunks),
        ));
        let result = parse_openai_chat_sse(resp.into(), &mut |_| panic!("unexpected text"))
            .await
            .unwrap();
        result.tool_calls
    }

    #[tokio::test]
    async fn signed_parallel_calls_keep_the_correct_signature_across_steps() {
        let first = streamed_calls(vec![
            json!([{"index":0,"id":"a","function":{"name":"one","arguments":"{\"minutes\":"}},
                   {"index":1,"id":"b","function":{"name":"two","arguments":"{}"}}]),
            json!([{"index":0,"function":{"arguments":"5}"},"extra_content":{
                "google":{"thought_signature":"opaque-A+/==","ignored":"private"},"unrelated":true}}]),
        ]).await;
        assert_eq!(first[0].arguments, json!({"minutes":5}));
        assert!(!format!("{first:?}").contains("opaque-A"));
        let second = streamed_calls(vec![
            json!([{"id":"c","function":{"name":"three","arguments":"{}"},
            "extra_content":{"google":{"thought_signature":"opaque-C"}}}]),
        ])
        .await;
        let mut turns = vec![ConversationTurn::User("test".into(), vec![])];
        for calls in [first, second] {
            turns.push(ConversationTurn::Assistant {
                text: String::new(),
                tool_calls: calls.clone(),
                raw_gemini_parts: None,
                responses: None,
            });
            for tc in calls {
                turns.push(ConversationTurn::ToolResult {
                    call_id: tc.id,
                    name: tc.name,
                    result_json: json!({"ok":true}),
                });
            }
        }
        let out = build_openai_messages("test", &turns);
        assert_eq!(
            out[2]["tool_calls"][0]["extra_content"],
            json!({"google":{"thought_signature":"opaque-A+/=="}})
        );
        assert!(out[2]["tool_calls"][1].get("extra_content").is_none());
        assert_eq!(out[3]["tool_call_id"], "a");
        assert_eq!(out[4]["tool_call_id"], "b");
        assert_eq!(
            out[5]["tool_calls"][0]["extra_content"]["google"]["thought_signature"],
            "opaque-C"
        );
        assert_eq!(out[6]["tool_call_id"], "c");
        assert!(
            !json!(build_openai_responses_input(&turns))
                .to_string()
                .contains("opaque-")
        );
    }

    #[tokio::test]
    async fn no_index_or_repeated_ids_do_not_merge_different_calls() {
        let calls = streamed_calls(vec![
            json!([{"id":"a","function":{"name":"one","arguments":"{"},"extra_content":{"google":{"thought_signature":"opaque-A"}}}]),
            json!([{"id":"b","function":{"name":"two","arguments":"{}"}}]),
            json!([{"id":"a","function":{"arguments":"}"}}]),
        ]).await;
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].id, "a");
        assert_eq!(calls[0].arguments, json!({}));
        assert_eq!(calls[0].google_signature.as_ref().unwrap().0, "opaque-A");
        assert_eq!(calls[1].id, "b");
        assert!(calls[1].google_signature.is_none());
    }

    #[test]
    fn nexus_chooses_responses_for_gpt_tool_models_and_aliases_only() {
        for name in [
            "gpt-6.3-astra",
            "gpt-6.2-sol",
            "gpt-6.3-astra@9-4",
            "gpt-6.2-astra-2026-01-01",
        ] {
            assert!(nexus_responses_model(name));
        }
        for name in [
            "gemini-4-hydrogen",
            "gpt-4.1",
            "gpt-6.3-astral",
            "private@gpt-6.3-astra",
        ] {
            assert!(!nexus_responses_model(name));
        }
    }

    #[test]
    fn nexus_rejection_reports_stage_without_echoing_the_body() {
        let body = "上游拒绝请求 private-data";
        let first = nexus_bad_request("fixture", "chat/completions", &[], body).to_string();
        assert!(first.contains("本轮首次请求") && !first.contains("private-data"));
        let tool = ConversationTurn::ToolResult {
            call_id: "a".into(),
            name: "metrics".into(),
            result_json: json!({}),
        };
        let later = nexus_bad_request("fixture", "chat/completions", &[tool], body).to_string();
        assert!(later.contains("工具结果回传") && !later.contains("private-data"));
    }
}
