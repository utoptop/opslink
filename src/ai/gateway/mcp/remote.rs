//! Read-only registration probe. No remote tool is executed or enabled by
//! discovery. Keep diagnostics independent of remote bodies and request URLs.
use reqwest::{
    Client, Response,
    header::{ACCEPT, HeaderMap, HeaderName, HeaderValue},
};
use serde_json::{Value, json};
use std::collections::HashSet;

const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_TOOLS: usize = 256;
const MAX_PAGES: u64 = 16;
const INVALID: &str = "Invalid MCP server response";

pub(super) fn headers(map: &serde_json::Map<String, Value>) -> Result<HeaderMap, &'static str> {
    const ERR: &str = "Invalid or reserved external MCP header";
    let mut out = HeaderMap::new();
    for (name, v) in map {
        let key = HeaderName::from_bytes(name.as_bytes()).map_err(|_| ERR)?;
        if matches!(
            key.as_str(),
            "host"
                | "connection"
                | "transfer-encoding"
                | "content-length"
                | "content-type"
                | "accept"
                | "upgrade"
                | "cookie"
                | "te"
                | "trailer"
                | "expect"
        ) || key.as_str().starts_with("mcp-")
            || key.as_str().starts_with("proxy-")
            || out.contains_key(&key)
        {
            return Err(ERR);
        }
        let mut val = HeaderValue::from_str(v.as_str().filter(|s| s.len() <= 8192).ok_or(ERR)?)
            .map_err(|_| ERR)?;
        val.set_sensitive(true);
        out.insert(key, val);
    }
    Ok(out)
}

async fn rpc(
    client: &Client,
    url: &str,
    headers: &HeaderMap,
    msg: Value,
) -> Result<Response, String> {
    let res = client
        .post(url)
        .headers(headers.clone())
        .json(&msg)
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "MCP request timed out"
            } else {
                "MCP transport failed"
            }
        })?;
    if !res.status().is_success() {
        return Err(format!("MCP HTTP {}", res.status().as_u16()));
    }
    Ok(res)
}

async fn body(mut response: Response, budget: &mut usize, id: u64) -> Result<Value, String> {
    if response
        .headers()
        .get("content-type")
        .is_some_and(|h| h.as_bytes().starts_with(b"text/event-stream"))
    {
        return Err("External discovery requires JSON replies".into());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "MCP response interrupted")?
    {
        *budget = budget
            .checked_sub(chunk.len())
            .ok_or("MCP discovery response too large")?;
        bytes.extend_from_slice(&chunk);
    }
    let msg: Value = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
    if msg["jsonrpc"] != "2.0"
        || msg["id"] != id
        || msg.get("error").is_some()
        || !msg["result"].is_object()
    {
        return Err(INVALID.into());
    }
    Ok(msg)
}

fn append(tools: &mut Vec<Value>, names: &mut HashSet<String>, page: &Value) -> Result<(), String> {
    let list = page["tools"].as_array().ok_or(INVALID)?;
    if tools.len() + list.len() > MAX_TOOLS {
        return Err("External MCP tool count exceeds limit".into());
    }
    for t in list {
        let name = t["name"]
            .as_str()
            .filter(|name| {
                !name.is_empty()
                    && name.len() <= 128
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            })
            .ok_or(INVALID)?;
        if !names.insert(name.to_owned()) {
            return Err("Duplicate tool name in external MCP catalog".into());
        }
        if t["inputSchema"]["type"] != "object"
            || t.get("description")
                .is_some_and(|s| !s.as_str().is_some_and(|text| text.len() <= 8192))
        {
            return Err(INVALID.into());
        }
        tools.push(t.clone());
    }
    Ok(())
}

pub(super) async fn discover(
    client: &Client,
    url: &str,
    mut headers: HeaderMap,
) -> Result<(Vec<Value>, Option<String>), String> {
    headers.insert(
        ACCEPT,
        HeaderValue::from_static("application/json, text/event-stream"),
    );
    let mut budget = MAX_BYTES;
    let init=rpc(client,url,&headers,json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":VERSIONS[0],"capabilities":{},"clientInfo":{"name":"opslink","version":env!("CARGO_PKG_VERSION")}
    }})).await?;
    let session = init.headers().get("mcp-session-id").cloned();
    let response = body(init, &mut budget, 1).await?;
    let result = &response["result"];
    let mut tools = Vec::new();
    let mut names = HashSet::new();
    // Legacy stateless endpoints return a tool catalog for every request.
    // Do not treat arbitrary HTTP 200 bodies as a successful handshake.
    if result.get("protocolVersion").is_none()
        && result["tools"].is_array()
        && result["nextCursor"].is_null()
    {
        append(&mut tools, &mut names, result)?;
        return Ok((tools, None));
    }
    let version = result["protocolVersion"]
        .as_str()
        .filter(|s| VERSIONS.contains(s))
        .ok_or("Unsupported external MCP version")?;
    if !result["capabilities"]["tools"].is_object() {
        return Err("External MCP server lacks tools capability".into());
    }
    if let Some(id) = session {
        if id.is_empty() || id.len() > 256 || !id.as_bytes().iter().all(u8::is_ascii_graphic) {
            return Err(INVALID.into());
        }
        headers.insert("mcp-session-id", id);
    }
    headers.insert(
        "mcp-protocol-version",
        version.parse().map_err(|_| INVALID)?,
    );
    rpc(
        client,
        url,
        &headers,
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await?;
    let mut params = json!({});
    let mut cursors = HashSet::new();
    for id in 2..MAX_PAGES + 2 {
        let res = rpc(
            client,
            url,
            &headers,
            json!({"jsonrpc":"2.0","id":id,"method":"tools/list","params":params}),
        )
        .await?;
        let msg = body(res, &mut budget, id).await?;
        let page = &msg["result"];
        append(&mut tools, &mut names, page)?;
        if page["nextCursor"].is_null() {
            return Ok((tools, Some(version.to_owned())));
        }
        let cursor = page["nextCursor"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 2048)
            .ok_or(INVALID)?;
        if !cursors.insert(cursor.to_owned()) {
            return Err("Repeated external MCP cursor".into());
        }
        params = json!({"cursor":cursor});
    }
    Err("Too many external MCP catalog pages".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_catalogs_and_reserved_headers_are_rejected() {
        for name in [
            "HOST",
            "Mcp-Session-Id",
            "Content-Length",
            "proxy-authorization",
            "Accept",
        ] {
            assert!(headers(json!({(name):"reserved"}).as_object().unwrap()).is_err());
        }
        let h = headers(
            json!({"authorization":"Bearer example"})
                .as_object()
                .unwrap(),
        )
        .unwrap();
        assert!(h["authorization"].is_sensitive());
        let mut tools = vec![];
        let mut names = HashSet::new();
        let page = json!({"tools":[{"name":"safe.name","inputSchema":{"type":"object"}}]});
        append(&mut tools, &mut names, &page).unwrap();
        for bad in [
            json!({}),
            json!({"tools":[{}]}),
            json!({"tools":[{"name":"bad/name","inputSchema":{"type":"object"}}]}),
            page,
        ] {
            assert!(append(&mut tools, &mut names, &bad).is_err());
        }
        assert_eq!(tools.len(), 1);
    }
}
