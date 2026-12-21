//! Derive every URL locally from the saved origin. The remote registry supplies
//! protocol choices and metadata only, never a destination for the saved key.
use super::*;

pub(crate) async fn lookup(ep: ProviderEndpoint<'_>, root: &str) -> AppResult<Value> {
    if let Some(info) = meter::profile() {
        return Ok(info);
    }
    let mut url = url::Url::parse(&format!("{root}/api/v1/models/"))
        .map_err(|_| AppError::BadRequest("Nexus URL".into()))?;
    url.path_segments_mut()
        .map_err(|_| AppError::BadRequest("Nexus URL".into()))?
        .pop_if_empty()
        .push(ep.model)
        .push("capabilities");
    let resp = ep
        .client
        .get(url)
        .timeout(std::time::Duration::from_secs(10))
        .bearer_auth(ep.api_key)
        .send()
        .await
        .map_err(|_| AppError::Upstream("Nexus AI 模型查询失败".into()))?;
    if matches!(resp.status().as_u16(), 403 | 404 | 405) {
        return Ok(Value::Null);
    }
    let obj = resp
        .error_for_status()
        .map_err(|_| AppError::Upstream("Nexus AI 无法读取模型能力".into()))?
        .json::<Value>()
        .await
        .map_err(|_| AppError::Upstream("Nexus AI 无效模型信息".into()))?;
    if obj["id"] != ep.model {
        return Err(AppError::Upstream("Nexus AI 模型 ID 不一致".into()));
    }
    meter::remember(&obj);
    Ok(obj)
}

pub(super) async fn claude<F: FnMut(String)>(
    ep: ProviderEndpoint<'_>,
    root: &str,
    system: &str,
    turns: &[ConversationTurn],
    tools: &[ToolSpec],
    mut emit: F,
) -> AppResult<LlmTurnResult> {
    let mut messages: Vec<Value> = vec![];
    for turn in turns {
        let mut content = Vec::new();
        let role = match turn {
            ConversationTurn::User(text, files) => {
                for f in files {
                    content.push(json!({"type":if f.mime=="application/pdf"{"document"}else{"image"},"source":{"type":"base64","media_type":f.mime,"data":f.data}}))
                }
                if !text.is_empty() {
                    content.push(json!({"type":"text","text":text}))
                }
                "user"
            }
            ConversationTurn::Assistant {
                text, tool_calls, ..
            } => {
                if !text.is_empty() {
                    content.push(json!({"type":"text","text":text}))
                }
                for call in tool_calls {
                    content.push(json!({"type":"tool_use","id":call.id,"name":call.name,"input":call.arguments}))
                }
                "assistant"
            }
            ConversationTurn::ToolResult {
                call_id,
                result_json,
                ..
            } => {
                content.push(json!({"type":"tool_result","tool_use_id":call_id,"content":result_json.to_string()}));
                "user"
            }
        };
        if !content.is_empty() {
            messages.push(json!({"role":role,"content":content}))
        }
    }
    let mut data = json!({"model":ep.model,"system":system,"messages":messages,"max_tokens":4096,"stream":true});
    if meter::profile().is_some_and(|p| p["capabilities"]["prompt_caching"] == true) {
        let (prefix, tail) = system
            .split_once("\nAUTO-INJECTED REDACTED")
            .map_or((system, ""), |(prefix, _)| {
                (prefix, &system[prefix.len()..])
            });
        data["system"] =
            json!([{"type":"text","text":prefix,"cache_control":{"type":"ephemeral"}}]);
        if !tail.is_empty() {
            data["system"]
                .as_array_mut()
                .unwrap()
                .push(json!({"type":"text","text":tail}));
        }
    }
    if !tools.is_empty() {
        data["tools"]=json!(tools.iter().map(|t|json!({"name":t.name,"description":t.description,"input_schema":t.parameters})).collect::<Vec<_>>())
    }
    let err = || AppError::Upstream("Nexus AI · Anthropic 消息流异常".into());
    let res = meter::tag(
        ep.client.post(format!("{root}/anthropic/v1/messages")),
        ep.provider_type,
    )
    .header("x-api-key", ep.api_key)
    .header("anthropic-version", "2023-06-01")
    .json(&data)
    .send()
    .await
    .map_err(|_| err())?;
    meter::response(&res, "anthropic/messages");
    let mut res = res.error_for_status().map_err(|_| err())?;
    let mut pending = Vec::new();
    let mut out = LlmTurnResult {
        usage: (0, 0),
        text: String::new(),
        images: vec![],
        tool_calls: vec![],
        raw_gemini_parts: None,
        responses: None,
    };
    let mut call: Option<(LlmToolCall, String)> = None;
    let mut bytes = 0;
    while let Some(chunk) = res.chunk().await.map_err(|_| err())? {
        bytes += chunk.len();
        if bytes > 8 * 1024 * 1024 {
            return Err(err());
        }
        pending.extend_from_slice(&chunk);
        while let Some(pos) = pending.iter().position(|b| *b == b'\n') {
            let line: Vec<_> = pending.drain(..=pos).collect();
            let Some(event) = line.strip_prefix(b"data:") else {
                continue;
            };
            let v: Value = serde_json::from_slice(event).map_err(|_| err())?;
            match v["type"].as_str() {
                Some("message_start") => {
                    let u = &v["message"]["usage"];
                    meter::usage(u);
                    out.usage.0 = [
                        "input_tokens",
                        "cache_read_input_tokens",
                        "cache_creation_input_tokens",
                    ]
                    .iter()
                    .map(|k| u[*k].as_u64().unwrap_or(0))
                    .sum();
                }
                Some("content_block_start") if v["content_block"]["type"] == "tool_use" => {
                    let b = &v["content_block"];
                    call = Some((
                        LlmToolCall {
                            id: b["id"].as_str().ok_or_else(err)?.into(),
                            name: b["name"].as_str().ok_or_else(err)?.into(),
                            arguments: b["input"].clone(),
                            google_signature: None,
                        },
                        String::new(),
                    ));
                }
                Some("content_block_delta") => {
                    if let Some(text) = v["delta"]["text"].as_str() {
                        out.text.push_str(text);
                        emit(text.into())
                    }
                    if let Some((_, buf)) = call.as_mut()
                        && let Some(s) = v["delta"]["partial_json"].as_str()
                    {
                        buf.push_str(s)
                    }
                }
                Some("content_block_stop") => {
                    if let Some((mut c, buf)) = call.take() {
                        if !buf.is_empty() {
                            c.arguments = serde_json::from_str(&buf).map_err(|_| err())?
                        }
                        out.tool_calls.push(c);
                    }
                }
                Some("message_delta") => {
                    meter::usage(&v["usage"]);
                    out.usage.1 = v["usage"]["output_tokens"].as_u64().unwrap_or(0)
                }
                Some("message_stop") => return Ok(out),
                Some("error") => return Err(err()),
                _ => {}
            }
        }
    }
    Err(err())
}
