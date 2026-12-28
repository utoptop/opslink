use crate::{
    error::AppResult,
    security::identity::{denied, env},
};
use axum::{extract::Request, middleware::Next, response::Response};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde_json::Value;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

static JWKS: Mutex<Option<(Instant, Value)>> = Mutex::const_new(None);
fn decode(v: &str) -> AppResult<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(v).map_err(|_| denied())
}
async fn validate(token: &str, team: &str, aud: &str) -> AppResult<()> {
    let (signed, sig) = token.rsplit_once('.').ok_or_else(denied)?;
    let (header, payload) = signed.split_once('.').ok_or_else(denied)?;
    let header: Value = serde_json::from_slice(&decode(header)?).map_err(|_| denied())?;
    let kid = header["kid"].as_str().ok_or_else(denied)?;
    if header["alg"] != "RS256" {
        return Err(denied());
    }
    let issuer = format!("https://{team}.cloudflareaccess.com");
    let mut cache = JWKS.lock().await;
    if cache
        .as_ref()
        .is_none_or(|(t, _)| t.elapsed() > Duration::from_secs(300))
    {
        let http = crate::security::proxy::apply_to_builder(
            reqwest::Client::builder().timeout(Duration::from_secs(6)),
            crate::security::proxy::ProxyScope::SsoAuth,
        )
        .map_err(|_| denied())?
        .build()
        .map_err(|_| denied())?;
        let data = http
            .get(format!("{issuer}/cdn-cgi/access/certs"))
            .send()
            .await
            .map_err(|_| denied())?
            .error_for_status()
            .map_err(|_| denied())?
            .json::<Value>()
            .await
            .map_err(|_| denied())?;
        *cache = Some((Instant::now(), data));
    }
    let keys = &cache.as_ref().ok_or_else(denied)?.1;
    let key = keys["keys"]
        .as_array()
        .and_then(|list| list.iter().find(|k| k["kid"] == kid && k["kty"] == "RSA"))
        .ok_or_else(denied)?;
    let n = decode(key["n"].as_str().ok_or_else(denied)?)?;
    let e = decode(key["e"].as_str().ok_or_else(denied)?)?;
    drop(cache);
    RsaPublicKeyComponents { n, e }
        .verify(
            &RSA_PKCS1_2048_8192_SHA256,
            signed.as_bytes(),
            &decode(sig)?,
        )
        .map_err(|_| denied())?;
    let p: Value = serde_json::from_slice(&decode(payload)?).map_err(|_| denied())?;
    let now = chrono::Utc::now().timestamp();
    if p["iss"] != issuer
        || p["exp"].as_i64().unwrap_or_default() <= now
        || p["nbf"].as_i64().unwrap_or_default() > now
        || !(p["aud"] == aud
            || p["aud"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v == aud)))
    {
        return Err(denied());
    }
    Ok(())
}
fn trusted_origin(req: &Request, public: Option<&str>) -> bool {
    let path = req.uri().path();
    if !path.starts_with("/api/") || path == "/api/v1/health" {
        return true;
    }
    // Standard MCP Bearer-only endpoint never authenticates via browser cookies.
    if path == "/api/v1/client/mcp" {
        if req.method() == axum::http::Method::OPTIONS {
            return true;
        }
        if !req.headers().contains_key("cookie") {
            return true;
        }
    }
    // Callback transactions have independent state, cookie and PKCE checks.
    if req.method() == axum::http::Method::GET
        && matches!(
            path,
            "/api/v1/auth/sso/google/callback"
                | "/api/v1/auth/sso/github/callback"
                | "/api/v1/github/oauth/callback"
                | "/api/v1/projects/github/callback"
                | "/api/v1/projects/github/manifest/callback"
        )
    {
        return true;
    }
    let headers = req.headers();
    if headers
        .get("sec-fetch-site")
        .is_some_and(|v| v == "cross-site" || v == "same-site")
    {
        return false;
    }
    let mut origins = headers.get_all("origin").iter();
    // Non-browser clients and same-origin GETs normally omit Origin.
    let Some(raw) = origins.next() else {
        return true;
    };
    if origins.next().is_some() {
        return false;
    }
    let Ok(origin) = raw.to_str() else {
        return false;
    };
    let Ok(u) = url::Url::parse(origin) else {
        return false;
    };
    if !matches!(u.scheme(), "http" | "https") || origin != u.origin().ascii_serialization() {
        return false;
    }
    if let Some(configured) = public {
        return url::Url::parse(configured).is_ok_and(|expected| expected.origin() == u.origin());
    }
    // Local installation without a public URL. Never trust forwarded headers.
    let mut hosts = headers.get_all("host").iter();
    let Some(host) = hosts.next().and_then(|h| h.to_str().ok()) else {
        return false;
    };
    hosts.next().is_none()
        && host.eq_ignore_ascii_case(&u[url::Position::BeforeHost..url::Position::AfterPort])
}
fn authorize(req: &Request) -> impl std::future::Future<Output = AppResult<()>> + Send + use<> {
    let trusted = trusted_origin(req, env("OPSLINK_PUBLIC_URL").as_deref());
    let health = matches!(req.uri().path(), "/api/v1/health" | "/api/v1/ready");
    let token = req.headers().get("cf-access-jwt-assertion").cloned();
    async move {
        if !trusted {
            return Err(crate::error::AppError::Structured {
                status: axum::http::StatusCode::FORBIDDEN,
                code: "ORIGIN_DENIED".into(),
                message: "Request origin denied".into(),
                details: Value::Null,
            });
        }
        let team = env("OPSLINK_ACCESS_TEAM");
        let aud = env("OPSLINK_ACCESS_AUD");
        if (team.is_some() || aud.is_some()) && !health {
            let team = team
                .filter(|v| v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
                .ok_or_else(denied)?;
            let token = token
                .as_ref()
                .and_then(|h| h.to_str().ok())
                .ok_or_else(denied)?;
            validate(token, &team, &aud.ok_or_else(denied)?).await?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Recent {
    elapsed: std::collections::VecDeque<(u64, u16)>,
    total: u64,
}
static RECENT: std::sync::LazyLock<std::sync::Mutex<Recent>> =
    std::sync::LazyLock::new(Default::default);

pub(crate) fn performance() -> Value {
    let (mut samples, total) = {
        let r = RECENT.lock().unwrap_or_else(|e| e.into_inner());
        (r.elapsed.clone().into_iter().collect::<Vec<_>>(), r.total)
    };
    samples.sort_unstable();
    let n = samples.len();
    let pct = |p: usize| {
        samples
            .get((n * p).div_ceil(100).saturating_sub(1))
            .map(|(us, _)| *us as f64 / 1000.)
    };
    serde_json::json!({"requests_since_start":total,"recent":n,"p50_ms":pct(50),"p95_ms":pct(95),"p99_ms":pct(99),"client_errors":samples.iter().filter(|(_,s)|(400..500).contains(s)).count(),"server_errors":samples.iter().filter(|(_,s)|*s>=500).count(),"scope":"server_time_to_headers"})
}

async fn attach_request_id(response: Response, id: &str, is_mcp: bool) -> Response {
    let status = response.status();
    let is_error_status = !status.is_success();
    if !is_error_status && !is_mcp {
        return response;
    }
    let is_json = response
        .headers()
        .get("content-type")
        .is_some_and(|v| v.as_bytes().starts_with(b"application/json"));
    if !is_json {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, 512 * 1024).await else {
        return Response::from_parts(parts, axum::body::Body::empty());
    };
    let Ok(mut val) = serde_json::from_slice::<Value>(&bytes) else {
        return Response::from_parts(parts, axum::body::Body::from(bytes));
    };
    let mut modified = false;
    if let Some(obj) = val.as_object_mut() {
        let is_rpc = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
        if is_rpc {
            if let Some(err) = obj.get_mut("error").and_then(Value::as_object_mut) {
                if !err.get("data").is_some_and(Value::is_object) {
                    err.insert("data".into(), serde_json::json!({}));
                }
                if let Some(data) = err.get_mut("data").and_then(Value::as_object_mut) {
                    data.insert("request_id".into(), Value::String(id.to_owned()));
                }
                modified = true;
            } else if let Some(res) = obj.get_mut("result").and_then(Value::as_object_mut)
                && res.get("isError").and_then(Value::as_bool) == Some(true)
            {
                let mut updated_err_text = None;
                if let Some(err_obj) = res
                    .get_mut("structuredContent")
                    .and_then(Value::as_object_mut)
                    .and_then(|sc| sc.get_mut("error"))
                    .and_then(Value::as_object_mut)
                {
                    if let Some(prev) = err_obj
                        .get("request_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty() && *s != id)
                        .map(str::to_owned)
                    {
                        err_obj.insert("operation_request_id".into(), Value::String(prev));
                    }
                    err_obj.insert("request_id".into(), Value::String(id.to_owned()));
                    updated_err_text = Some(Value::Object(err_obj.clone()).to_string());
                    modified = true;
                }
                if let Some(text) = updated_err_text
                    && let Some(first) = res
                        .get_mut("content")
                        .and_then(Value::as_array_mut)
                        .and_then(|arr| arr.first_mut())
                        .and_then(Value::as_object_mut)
                {
                    first.insert("text".into(), Value::String(text));
                }
            }
        } else if is_error_status {
            if let Some(prev) = obj
                .get("request_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && *s != id)
                .map(str::to_owned)
            {
                obj.insert("operation_request_id".into(), Value::String(prev));
            }
            obj.insert("request_id".into(), Value::String(id.to_owned()));
            modified = true;
        }
    }
    if modified && let Ok(encoded) = serde_json::to_vec(&val) {
        parts.headers.remove(axum::http::header::CONTENT_LENGTH);
        return Response::from_parts(parts, axum::body::Body::from(encoded));
    }
    Response::from_parts(parts, axum::body::Body::from(bytes))
}

/// Correlation only. A remote trace never grants authority or controls sampling.
fn trace_id(headers: &axum::http::HeaderMap) -> String {
    let mut iter = headers.get_all("traceparent").iter();
    if let Some(parent) = iter.next().and_then(|h| h.to_str().ok())
        && iter.next().is_none()
        && parent.len() == 55
    {
        let mut parts = parent.split('-');
        let hex = |s: &str| s.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'));
        if let (Some("00"), Some(trace), Some(span), Some(flags), None) =
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
            && trace.len() == 32 && span.len() == 16 && flags.len() == 2
            && hex(trace) && hex(span) && hex(flags)
            && trace.trim_matches('0') != "" && span.trim_matches('0') != ""
        {
            return trace.to_owned();
        }
    }
    uuid::Uuid::new_v4().simple().to_string()
}

pub async fn layer(req: Request, next: Next) -> Response {
    use tracing::Instrument;
    let started = Instant::now();
    let path = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .cloned();
    use axum::{http::HeaderValue, response::IntoResponse};
    let uri_path = req.uri().path().to_owned();
    let api = uri_path.starts_with("/api/");
    let workspace = uri_path.starts_with("/api/v1/workspaces");
    let is_mcp = uri_path == "/api/v1/client/mcp" || uri_path == "/mcp";
    let id = uuid::Uuid::new_v4().to_string();
    let trace = trace_id(req.headers());
    let span = tracing::info_span!("http.request", request_id=%id, trace_id=%trace);
    let mut response = match authorize(&req).await {
        Ok(()) => next.run(req).instrument(span).await,
        Err(e) => e.into_response(),
    };
    // Extractor errors can contain reflected input. Keep secret-bearing
    // workspace requests on the same sanitized error envelope.
    if workspace
        && matches!(response.status().as_u16(), 400 | 413 | 415 | 422)
        && !response
            .headers()
            .get("content-type")
            .is_some_and(|v| v.as_bytes().starts_with(b"application/json"))
    {
        response = crate::error::AppError::Structured {
            status: response.status(),
            code: "INVALID_WORKSPACE_INPUT".into(),
            message: "Invalid request. Check the JSON schema, size and query parameters.".into(),
            details: Value::Null,
        }
        .into_response();
    }
    if api || is_mcp {
        let status = response.status().as_u16();
        let us = started.elapsed().as_micros() as u64;
        response = attach_request_id(response, &id, is_mcp).await;
        if let Ok(h) = HeaderValue::from_str(&id) {
            response.headers_mut().insert("x-request-id", h);
        }
        if let Ok(h) = HeaderValue::from_str(&trace) {
            response.headers_mut().insert("x-trace-id", h);
        }
        let route = path.as_ref().map(|v| v.as_str()).unwrap_or("unmatched");
        tracing::debug!(request_id=%id, trace_id=%trace, route, status,elapsed_us=us,"API response");
        let mut r = RECENT.lock().unwrap_or_else(|e| e.into_inner());
        if r.elapsed.len() == 2048 {
            r.elapsed.pop_front();
        }
        r.elapsed.push_back((us, status));
        r.total = r.total.saturating_add(1);
    }
    let error = !response.status().is_success();
    let headers = response.headers_mut();
    if api || error {
        headers.insert("cache-control", HeaderValue::from_static("no-store"));
    }
    headers.insert("referrer-policy", HeaderValue::from_static("same-origin"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("content-security-policy",HeaderValue::from_static(concat!(
        "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; ",
        "script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; ",
        "style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: blob: https:; ",
        "worker-src 'self' blob:; connect-src 'self' https://challenges.cloudflare.com; ",
        "form-action 'self' https://github.com"
    )));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::HeaderValue};
    #[test]
    fn checks_browser_and_ws_origins() {
        let mut req = Request::builder()
            .uri("/api/v1/hosts")
            .method("POST")
            .header("host", "127.0.0.1:8080")
            .body(Body::empty())
            .unwrap();
        let public = Some("https://ops.example.org/");
        assert!(trusted_origin(&req, None));
        req.headers_mut()
            .insert("origin", HeaderValue::from_static("http://127.0.0.1:8080"));
        assert!(trusted_origin(&req, None));
        assert!(!trusted_origin(&req, public));
        req.headers_mut().insert(
            "origin",
            HeaderValue::from_static("https://ops.example.org"),
        );
        assert!(trusted_origin(&req, public));
        req.headers_mut().append(
            "origin",
            HeaderValue::from_static("https://other.example.org"),
        );
        assert!(!trusted_origin(&req, public));
        req.headers_mut().remove("origin");
        req.headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("same-site"));
        assert!(!trusted_origin(&req, public));
        *req.method_mut() = axum::http::Method::GET;
        req.headers_mut()
            .insert("upgrade", HeaderValue::from_static("websocket"));
        assert!(!trusted_origin(&req, public));
        *req.uri_mut() = "/api/v1/auth/sso/github/callback".parse().unwrap();
        assert!(trusted_origin(&req, public));
        *req.uri_mut() = "/api/v1/github/oauth/callback".parse().unwrap();
        assert!(trusted_origin(&req, public));
        *req.method_mut() = axum::http::Method::POST;
        assert!(!trusted_origin(&req, public));
    }

    #[tokio::test]
    async fn attach_request_id_keeps_mcp_jsonrpc_strict_and_preserves_rest_and_sse() {
        let rid = "req-trace-12345";

        // 1. JSON-RPC error: no outer request_id; only error.data.request_id
        let rpc_err = Response::builder()
            .status(axum::http::StatusCode::OK)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 7,
                    "error": {"code": -32601, "message": "Method not found"}
                })
                .to_string(),
            ))
            .unwrap();
        let out = attach_request_id(rpc_err, rid, true).await;
        let bytes = axum::body::to_bytes(out.into_body(), 65536).await.unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v.get("request_id").is_none());
        assert_eq!(v["error"]["data"]["request_id"], rid);
        assert_eq!(v.as_object().unwrap().len(), 3);

        // 2. MCP tool error (isError=true): no outer or result top-level request_id; only structuredContent.error & content[0].text
        let inner = serde_json::json!({"code": "CLIENT_SCOPE", "message": "Denied"});
        let mcp_tool_err = Response::builder()
            .status(axum::http::StatusCode::OK)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 8,
                    "result": {
                        "content": [{"type": "text", "text": inner.to_string()}],
                        "structuredContent": {"error": inner},
                        "isError": true
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let out = attach_request_id(mcp_tool_err, rid, true).await;
        let bytes = axum::body::to_bytes(out.into_body(), 65536).await.unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v.get("request_id").is_none());
        assert!(v["result"].get("request_id").is_none());
        assert_eq!(v["result"]["structuredContent"]["error"]["request_id"], rid);
        let parsed_text: Value =
            serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(parsed_text["request_id"], rid);

        // 3. REST error: top-level request_id preserved
        let rest_err = Response::builder()
            .status(axum::http::StatusCode::FORBIDDEN)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"code": "CLIENT_SCOPE", "error": "Denied"}).to_string(),
            ))
            .unwrap();
        let out = attach_request_id(rest_err, rid, false).await;
        let bytes = axum::body::to_bytes(out.into_body(), 65536).await.unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["request_id"], rid);

        // 4. SSE response: completely untouched
        let sse_body = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n";
        let sse_resp = Response::builder()
            .status(axum::http::StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(Body::from(sse_body))
            .unwrap();
        let out = attach_request_id(sse_resp, rid, true).await;
        assert_eq!(
            out.headers().get("content-type").unwrap().to_str().unwrap(),
            "text/event-stream"
        );
        let bytes = axum::body::to_bytes(out.into_body(), 65536).await.unwrap();
        assert_eq!(bytes.as_ref(), sse_body.as_bytes());
    }
}

#[test]
fn w3c_trace_context_is_validated_before_logging() {
    let mut h = axum::http::HeaderMap::new();
    let value = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    h.insert("traceparent", value.parse().unwrap());
    assert_eq!(trace_id(&h), &value[3..35]);
    h.append("traceparent", value.parse().unwrap());
    assert_ne!(trace_id(&h), &value[3..35]);
    h.insert("traceparent", "00-00000000000000000000000000000000-00f067aa0ba902b7-01".parse().unwrap());
    assert_ne!(trace_id(&h), "00000000000000000000000000000000");
}
