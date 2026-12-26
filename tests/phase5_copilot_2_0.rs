//! Phase 5 — Comprehensive Acceptance & Security Test Suite for:
//! 1. Terminal Right-Side AI Co-Pilot & Live PTY Control Bridge (Upgrade 1)
//! 2. OpsLink AI Copilot 2.0 Unified Gateway (Upgrade 2):
//!    - 21-Vendor Catalog & Multi-Instance Provider CRUD + Secret Masking
//!    - Native Adapters: Anthropic Claude SSE (thinking + tool_use), DeepSeek reasoning_content,
//!      Ollama native /api/tags & /api/chat NDJSON
//!    - SSRF Protection & LAN Allowlist (cloud metadata permanently blocked)
//!    - Native Image Generation (OpenAI & Gemini), Encrypted Disk Assets, Cross-User Isolation,
//!      Magic-Byte Mismatch & Oversize Rejection, Truthful `CAPABILITY_NOT_SUPPORTED`,
//!      and Authorized Cross-Provider Delegation (`allow_cross_provider`)
//!    - Structured Budget Error Codes, Concurrent Atomic Reservations, 50/80/90/100% Alerts
//!    - Model Registry, 4-Tier Capability Precedence, Versioned USD/CNY Pricing
//!    - Remote MCP Governance (stdio blocked, SSRF enforced, tools/list discovery)
//!    - Versioned Prompt Templates (publish + restore) & Secret-Scrubbed Long-Term Memory
//!    - Session Branching, Context Compaction & AI Request Telemetry Logs

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc};
use tower::ServiceExt;

use aegis_ssh::ai::gateway::{assets, budgets, ssrf};
use aegis_ssh::build_router;
use aegis_ssh::config::Config;
use aegis_ssh::db::Database;
use aegis_ssh::state::AppState;

/// Minimal valid 1x1 transparent PNG (67 bytes) for real magic-byte + asset tests.
const TINY_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
    0x42, 0x60, 0x82,
];

struct TestApp {
    _dir: TempDir,
    state: AppState,
    app: Router,
    cookie: String,
}

async fn setup_app() -> TestApp {
    let dir = TempDir::new().unwrap();
    let config = Config {
        bind_addr: "127.0.0.1:0".to_string(),
        data_dir: dir.path().to_path_buf(),
        vault_idle_timeout_secs: 600,
        session_ttl_secs: 3600,
        secure_cookie: false,
        monitor_bg_interval_secs: 60,
        monitor_ws_interval_secs: 2,
        monitor_retention_hours: 24,
    };
    let db = Database::open(&config.db_path()).unwrap();
    let state = AppState::new(config, db);
    let app = build_router(state.clone());

    let (st, set_cookie, _) = json_req(
        &app,
        "POST",
        "/api/v1/auth/setup",
        None,
        Some(json!({
            "username": "admin",
            "password": "Admin-Copilot2-Password-2026!",
            "master_password": "vault-master-copilot2-2026!"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = set_cookie.unwrap().split(';').next().unwrap().to_string();

    TestApp {
        _dir: dir,
        state,
        app,
        cookie,
    }
}

async fn json_req(
    app: &Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Option<String>, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let req = if let Some(v) = body {
        b.header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .unwrap()
    } else {
        b.body(Body::empty()).unwrap()
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let set_cookie = res
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }))
    };
    (status, set_cookie, val)
}

async fn raw_get(app: &Router, uri: &str, cookie: &str) -> (StatusCode, Vec<u8>) {
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, bytes.to_vec())
}

async fn sse_post_events(
    app: &Router,
    uri: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Vec<Value>) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    let mut events = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("data:")
            && let Ok(val) = serde_json::from_str::<Value>(rest.trim())
        {
            events.push(val);
        }
    }
    (status, events)
}

async fn spawn_mock_server(router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://127.0.0.1:{port}")
}

fn openai_tool_call_sse(id: &str, name: &str, args: Value) -> String {
    let chunk = json!({
        "choices": [{
            "index": 0,
            "delta": {
                "role": "assistant",
                "tool_calls": [{
                    "index": 0,
                    "id": id,
                    "type": "function",
                    "function": { "name": name, "arguments": args.to_string() }
                }]
            }
        }]
    });
    let done = json!({ "choices": [{ "index": 0, "delta": {}, "finish_reason": "tool_calls" }] });
    format!("data: {chunk}\n\ndata: {done}\n\ndata: [DONE]\n\n")
}

fn openai_text_sse(text: &str) -> String {
    let chunk = json!({
        "choices": [{ "index": 0, "delta": { "role": "assistant", "content": text } }]
    });
    let done = json!({
        "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }],
        "usage": { "prompt_tokens": 42, "completion_tokens": 18, "total_tokens": 60 }
    });
    format!("data: {chunk}\n\ndata: {done}\n\ndata: [DONE]\n\n")
}

/// Test 1 (Upgrade 1): Right-Side Terminal AI Co-Pilot & Live PTY Control Bridge.
/// Verifies opt-in authorization, redacted screen tail, AI tool `terminal_send_input`,
/// cross-user isolation, and immediate revocation on toggle-off & Vault lock.
#[tokio::test]
async fn t1_terminal_ai_live_control_and_revocation() {
    let ta = setup_app().await;

    // Create a host record so host_id resolves cleanly
    let (st, _, host) = json_req(
        &ta.app,
        "POST",
        "/api/v1/hosts",
        Some(&ta.cookie),
        Some(json!({
            "name": "term-node",
            "hostname": "10.0.0.22",
            "port": 22,
            "username": "ops",
            "auth_type": "password",
            "password": "dummy-password",
            "tags": ["prod"],
            "notes": ""
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let host_id = host["id"].as_str().unwrap().to_string();

    // Register a live PTY bridge channel for `admin`
    let (pty_tx, mut pty_rx) = mpsc::channel::<Bytes>(32);
    let term_id = ta
        .state
        .collab_terminals
        .register_with_input("admin", &host_id, "term-node", Some(pty_tx))
        .await;

    // 1. Default control_enabled MUST be false -> AI send_input (require_ai_control=true) MUST be rejected,
    // and unshared terminal MUST NOT buffer output!
    ta.state
        .collab_terminals
        .record_output(&term_id, b"unshared-secret-before-opt-in\n")
        .await;
    assert!(
        ta.state
            .collab_terminals
            .send_input("admin", Some(&host_id), &term_id, "ss -tulpn\r", true)
            .await
            .is_err(),
        "AI terminal send without opt-in must fail"
    );

    // 2. Enable AI terminal control (also enables redacted output observation)
    let (st, _, ctrl_meta) = json_req(
        &ta.app,
        "POST",
        &format!("/api/v1/terminals/{term_id}/control"),
        Some(&ta.cookie),
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "ctrl_meta: {ctrl_meta}");
    assert_eq!(ctrl_meta["terminal"]["control_enabled"], true);
    assert_eq!(ctrl_meta["terminal"]["shared"], true);

    // Push simulated terminal output containing a secret token (must be redacted!)
    ta.state
        .collab_terminals
        .record_output(
            &term_id,
            b"ops@term-node:~$ export OPENAI_API_KEY=sk-secret99999999999999999999\nnginx: [emerg] bind() to 0.0.0.0:443 failed (98: Address already in use)\n",
        )
        .await;

    // 3. Tail endpoint returns redacted output (secret scrubbed, pre-opt-in output NOT present!)
    let (st, _, tail) = json_req(
        &ta.app,
        "GET",
        &format!("/api/v1/terminals/{term_id}/tail?lines=50"),
        Some(&ta.cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "tail: {tail}");
    let redacted = tail["terminal"]["output_redacted"].as_str().unwrap_or("");
    assert!(redacted.contains("Address already in use"), "tail: {redacted}");
    assert!(
        !redacted.contains("unshared-secret-before-opt-in"),
        "output before opt-in must never be buffered!"
    );
    assert!(
        !redacted.contains("sk-secret99999999999999999999"),
        "secret leaked in terminal tail!"
    );

    // 4. Direct REST send (human 1-click Run button) delivers command + CR into PTY channel
    let (st, _, _) = json_req(
        &ta.app,
        "POST",
        &format!("/api/v1/terminals/{term_id}/send"),
        Some(&ta.cookie),
        Some(json!({ "data": "ss -tulpn | grep 443", "execute": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let sent_bytes = tokio::time::timeout(Duration::from_secs(2), pty_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&sent_bytes), "ss -tulpn | grep 443\r");

    // 5. End-to-end Terminal AI chat calling `terminal_send_input` tool directly
    let step = Arc::new(AtomicUsize::new(0));
    let step_c = step.clone();
    let tid_c = term_id.clone();
    let mock_ai = spawn_mock_server(Router::new().route(
        "/v1/chat/completions",
        post(move |_json: Json<Value>| {
            let s = step_c.fetch_add(1, Ordering::SeqCst);
            let tid = tid_c.clone();
            async move {
                let body = if s == 0 {
                    openai_tool_call_sse(
                        "call_term_1",
                        "terminal_send_input",
                        json!({
                            "terminal_id": tid,
                            "command": "lsof -i :443",
                            "execute": true,
                            "reason": "Inspect which process holds port 443"
                        }),
                    )
                } else {
                    openai_text_sse("已向实时终端发送 `lsof -i :443` 排查端口占用。")
                };
                ([(header::CONTENT_TYPE, "text/event-stream")], body)
            }
        }),
    ))
    .await;

    let (st, _, prov) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/providers",
        Some(&ta.cookie),
        Some(json!({
            "name": "Mock OpenAI Term",
            "provider_type": "openai",
            "base_url": format!("{mock_ai}/v1"),
            "model": "gpt-4.1",
            "api_key": "sk-mock-term-key-1234567890",
            "proxy_mode": "direct",
            "is_default": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let prov_id = prov["id"].as_str().unwrap().to_string();

    let (st, events) = sse_post_events(
        &ta.app,
        "/api/v1/ai/chat",
        &ta.cookie,
        json!({
            "host_ids": [host_id],
            "provider_id": prov_id,
            "terminal_id": term_id,
            "messages": [{ "role": "user", "content": "直接帮我在右侧终端里检查 443 端口占用" }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        events
            .iter()
            .any(|e| e["type"] == "tool_result" && e["name"] == "terminal_send_input" && e["ok"] == true),
        "expected terminal_send_input tool_result ok=true, events={events:?}"
    );
    let ai_sent = tokio::time::timeout(Duration::from_secs(2), pty_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&ai_sent), "lsof -i :443\r");

    // 6. Cross-user isolation check on registry
    assert!(
        ta.state
            .collab_terminals
            .send_input("other_user", Some(&host_id), &term_id, "whoami\r", true)
            .await
            .is_err(),
        "cross-user send_input MUST fail"
    );

    // 7. Revoke AI control -> immediate rejection
    let (st, _, ctrl_off) = json_req(
        &ta.app,
        "POST",
        &format!("/api/v1/terminals/{term_id}/control"),
        Some(&ta.cookie),
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ctrl_off["terminal"]["control_enabled"], false);
    assert!(
        ta.state
            .collab_terminals
            .send_input("admin", Some(&host_id), &term_id, "ls\r", true)
            .await
            .is_err()
    );

    // 8. Re-enable then lock Vault -> control_enabled must be auto-revoked!
    ta.state
        .collab_terminals
        .set_control("admin", &term_id, true)
        .await
        .unwrap();
    let (st, _, _) = json_req(&ta.app, "POST", "/api/v1/auth/lock", Some(&ta.cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        ta.state
            .collab_terminals
            .send_input("admin", Some(&host_id), &term_id, "ls\r", true)
            .await
            .is_err(),
        "Vault lock must revoke terminal AI control"
    );
}

/// Test 2 (Upgrade 2): 21-Vendor Catalog, Multi-Instance Masking, Anthropic Claude Native SSE
/// (thinking + tool_use), DeepSeek reasoning_content, Ollama native + SSRF & LAN Allowlist.
#[tokio::test]
async fn t2_multi_vendor_adapters_anthropic_deepseek_ollama_ssrf() {
    let ta = setup_app().await;

    // 1. Verify 21-vendor catalog, 25 capabilities, 11 scenarios, 9 strategies
    let (st, _, catalog) = json_req(&ta.app, "GET", "/api/v1/ai/gateway/catalog", Some(&ta.cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(catalog["providers"].as_array().unwrap().len(), 21);
    assert_eq!(catalog["capabilities"].as_array().unwrap().len(), 24);
    assert_eq!(catalog["scenarios"].as_array().unwrap().len(), 11);
    assert_eq!(catalog["strategies"].as_array().unwrap().len(), 9);

    // 2. Mock Anthropic Claude native /v1/messages SSE server (thinking + final text)
    let claude_headers = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let ch_clone = claude_headers.clone();
    let claude_url = spawn_mock_server(Router::new().route(
        "/v1/messages",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let store = ch_clone.clone();
            async move {
                let mut h = store.lock().await;
                if let Some(v) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
                    h.push(("x-api-key".into(), v.to_string()));
                }
                if let Some(v) = headers.get("anthropic-version").and_then(|v| v.to_str().ok()) {
                    h.push(("anthropic-version".into(), v.to_string()));
                }
                if let Some(v) = headers.get("x-custom-trace").and_then(|v| v.to_str().ok()) {
                    h.push(("x-custom-trace".into(), v.to_string()));
                }
                assert!(body.get("thinking").is_some(), "expected thinking block when enable_thinking=true");
                let sse = concat!(
                    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":55}}}\n\n",
                    "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n",
                    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Inspecting cluster health...\"}}\n\n",
                    "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
                    "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
                    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Claude 诊断完成：系统运行正常。\"}}\n\n",
                    "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":21}}\n\n",
                    "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
                );
                ([(header::CONTENT_TYPE, "text/event-stream")], sse)
            }
        }),
    ))
    .await;

    // Create two instances of Anthropic (multi-instance test) with encrypted custom headers
    let (st, _, claude_p1) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/providers",
        Some(&ta.cookie),
        Some(json!({
            "name": "Claude Prod",
            "provider_type": "anthropic",
            "base_url": claude_url,
            "model": "claude-sonnet-4-20250514",
            "api_key": "sk-ant-secret-key-0001",
            "custom_headers": { "x-custom-trace": "opslink-test" },
            "api_version": "2023-06-01",
            "proxy_mode": "direct",
            "is_default": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(claude_p1["has_api_key"], true);
    assert_eq!(claude_p1["has_custom_headers"], true);
    assert!(!claude_p1.to_string().contains("sk-ant-secret-key-0001"), "API key must NEVER leak in DTO");
    let claude_id = claude_p1["id"].as_str().unwrap().to_string();

    let (st, _, _) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/providers",
        Some(&ta.cookie),
        Some(json!({
            "name": "Claude Staging",
            "provider_type": "anthropic",
            "base_url": claude_url,
            "model": "claude-3-5-haiku-20241022",
            "api_key": "sk-ant-secret-key-0002",
            "proxy_mode": "direct",
            "is_default": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, events) = sse_post_events(
        &ta.app,
        "/api/v1/ai/chat",
        &ta.cookie,
        json!({
            "provider_id": claude_id,
            "enable_thinking": true,
            "messages": [{ "role": "user", "content": "请简要总结" }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        events.iter().any(|e| e["type"] == "reasoning_summary_delta"
            && e["delta"].as_str().unwrap_or("").contains("Inspecting cluster")),
        "expected Anthropic thinking delta, got: {events:?}"
    );
    assert!(
        events.iter().any(|e| e["type"] == "done"
            && e["content"].as_str().unwrap_or("").contains("Claude 诊断完成")),
        "expected Anthropic final content, got: {events:?}"
    );
    let recorded_headers = claude_headers.lock().await.clone();
    assert!(recorded_headers.contains(&("x-api-key".into(), "sk-ant-secret-key-0001".into())));
    assert!(recorded_headers.contains(&("anthropic-version".into(), "2023-06-01".into())));
    assert!(recorded_headers.contains(&("x-custom-trace".into(), "opslink-test".into())));

    // 3. DeepSeek native reasoning_content SSE streaming
    let ds_url = spawn_mock_server(Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            let sse = format!(
                "data: {}\n\ndata: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                json!({"choices":[{"index":0,"delta":{"reasoning_content":"Analyzing kernel oom..."}}]}),
                json!({"choices":[{"index":0,"delta":{"content":"DeepSeek 推理完成。"}}]}),
                json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":20,"completion_tokens":15,"total_tokens":35}})
            );
            ([(header::CONTENT_TYPE, "text/event-stream")], sse)
        }),
    ))
    .await;
    let (st, _, ds_prov) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/providers",
        Some(&ta.cookie),
        Some(json!({
            "name": "DeepSeek R1",
            "provider_type": "deepseek",
            "base_url": format!("{ds_url}/v1"),
            "model": "deepseek-reasoner",
            "api_key": "sk-ds-test-key",
            "proxy_mode": "direct",
            "is_default": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, events) = sse_post_events(
        &ta.app,
        "/api/v1/ai/chat",
        &ta.cookie,
        json!({
            "provider_id": ds_prov["id"].as_str().unwrap(),
            "messages": [{ "role": "user", "content": "分析 OOM" }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        events.iter().any(|e| e["type"] == "reasoning_summary_delta"
            && e["delta"].as_str().unwrap_or("").contains("kernel oom")),
        "expected DeepSeek reasoning_content delta, got: {events:?}"
    );

    // 4. Ollama native /api/tags & /api/chat + SSRF / Cloud Metadata protection
    let ollama_url = spawn_mock_server(
        Router::new()
            .route(
                "/api/tags",
                get(|| async {
                    Json(json!({
                        "models": [{ "name": "qwen2.5:14b" }, { "name": "deepseek-r1:14b" }]
                    }))
                }),
            )
            .route(
                "/api/chat",
                post(|| async {
                    let ndjson = format!(
                        "{}\n{}\n",
                        json!({"message":{"role":"assistant","content":"Ollama 本地响应正常"},"done":false}),
                        json!({"message":{"role":"assistant","content":""},"done":true,"prompt_eval_count":15,"eval_count":9})
                    );
                    ([(header::CONTENT_TYPE, "application/x-ndjson")], ndjson)
                }),
            ),
    )
    .await;

    let (st, _, ol_prov) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/providers",
        Some(&ta.cookie),
        Some(json!({
            "name": "Local Ollama",
            "provider_type": "ollama",
            "base_url": ollama_url,
            "model": "qwen2.5:14b",
            "proxy_mode": "direct",
            "is_default": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let ol_id = ol_prov["id"].as_str().unwrap().to_string();

    // Without 127.0.0.1 in LAN allowlist, sync-models MUST be blocked by SSRF guard!
    let (st, _, _) = json_req(
        &ta.app,
        "POST",
        &format!("/api/v1/ai/providers/{ol_id}/sync-models"),
        Some(&ta.cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "local Ollama must be blocked before LAN allowlist");

    // Cloud metadata endpoint MUST ALWAYS be blocked even if 169.254.0.0/16 is allowlisted!
    let _ = ssrf::save_lan_allowlist(&ta.state.db, vec!["169.254.0.0/16".into(), "127.0.0.1".into()])
        .await
        .unwrap();
    assert!(
        ssrf::validate_outbound_url(
            &ta.state.db,
            "http://169.254.169.254/latest/meta-data/",
            true,
            "test"
        )
        .await
        .is_err(),
        "cloud metadata MUST NEVER be allowlisted"
    );

    // Now that 127.0.0.1 is in LAN allowlist, Ollama sync + native NDJSON chat MUST succeed!
    let (st, _, sync_res) = json_req(
        &ta.app,
        "POST",
        &format!("/api/v1/ai/providers/{ol_id}/sync-models"),
        Some(&ta.cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "sync_res: {sync_res}");
    assert_eq!(sync_res["synced_count"], 2);

    let (st, events) = sse_post_events(
        &ta.app,
        "/api/v1/ai/chat",
        &ta.cookie,
        json!({
            "provider_id": ol_id,
            "messages": [{ "role": "user", "content": "测试本地 Ollama" }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        events
            .iter()
            .any(|e| e["type"] == "done" && e["content"].as_str().unwrap_or("").contains("Ollama 本地响应正常")),
        "expected Ollama NDJSON content, got: {events:?}"
    );
}

/// Test 3 (Upgrade 2): Image Generation (OpenAI & Gemini), Encrypted Disk Persistence,
/// Cross-User Isolation, Magic-Byte Mismatch Rejection, Truthful `CAPABILITY_NOT_SUPPORTED`,
/// and Authorized Cross-Provider Delegation.
#[tokio::test]
async fn t3_image_generation_assets_isolation_and_cross_provider_delegation() {
    let ta = setup_app().await;
    let png_b64 = B64.encode(TINY_PNG);

    // 1. Magic-byte mismatch rejection (plain text pretending to be image/png)
    let (st, _, _) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/assets",
        Some(&ta.cookie),
        Some(json!({
            "name": "fake.png",
            "mime_type": "image/png",
            "data_base64": B64.encode(b"THIS IS NOT A PNG FILE")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "magic-byte mismatch must be rejected");

    // 2. Valid PNG upload persists encrypted on disk (raw PNG header must NOT exist in plaintext .enc!)
    let (st, _, up_res) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/assets",
        Some(&ta.cookie),
        Some(json!({
            "name": "ref.png",
            "mime_type": "image/png",
            "data_base64": png_b64
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let ref_asset_id = up_res["asset"]["id"].as_str().unwrap().to_string();
    let enc_path = ta.state.config.data_dir.join("assets").join(format!("{ref_asset_id}.enc"));
    let disk_bytes = std::fs::read(&enc_path).expect("encrypted asset file must exist on disk");
    assert!(
        !disk_bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47]),
        "asset on disk MUST be encrypted, not plaintext PNG!"
    );

    // Owner download returns exact original PNG bytes
    let (st, dl_bytes) = raw_get(
        &ta.app,
        &format!("/api/v1/ai/assets/{ref_asset_id}/content"),
        &ta.cookie,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dl_bytes, TINY_PNG);

    // Cross-user isolation: another user cannot read or delete admin's asset!
    assert!(
        assets::load_asset_bytes(&ta.state, "bob_other_user", &ref_asset_id)
            .await
            .is_err(),
        "cross-user asset read MUST be rejected"
    );
    assert!(
        assets::delete_asset(&ta.state, "bob_other_user", &ref_asset_id)
            .await
            .is_err(),
        "cross-user asset delete MUST be rejected with Unauthorized"
    );

    // 3. Mock OpenAI Images + Mock Gemini native image + Mock Anthropic (calling generate_image tool)
    let png_b64_oai = png_b64.clone();
    let oai_img_url = spawn_mock_server(Router::new().route(
        "/v1/images/generations",
        post(move |_json: Json<Value>| {
            let b64 = png_b64_oai.clone();
            async move {
                Json(json!({
                    "created": 1766000000,
                    "data": [{ "b64_json": b64, "revised_prompt": "OpsLink dark architecture" }]
                }))
            }
        }),
    ))
    .await;

    let png_b64_gem = png_b64.clone();
    let gem_img_url = spawn_mock_server(Router::new().route(
        "/v1beta/models/{model_action}",
        post(move || {
            let b64 = png_b64_gem.clone();
            async move {
                Json(json!({
                    "candidates": [{
                        "content": {
                            "parts": [
                                { "text": "Here is your diagram" },
                                { "inlineData": { "mimeType": "image/png", "data": b64 } }
                            ]
                        }
                    }]
                }))
            }
        }),
    ))
    .await;

    let claude_step = Arc::new(AtomicUsize::new(0));
    let cs = claude_step.clone();
    let claude_url = spawn_mock_server(Router::new().route(
        "/v1/messages",
        post(move |_json: Json<Value>| {
            let s = cs.fetch_add(1, Ordering::SeqCst);
            async move {
                let sse = if s.is_multiple_of(2) {
                    concat!(
                        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_img_1\",\"name\":\"generate_image\",\"input\":{}}}\n\n",
                        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"prompt\\\":\\\"OpsLink cluster topology diagram\\\"}\"}}\n\n",
                        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
                        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":25}}\n\n",
                        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
                    )
                } else {
                    concat!(
                        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
                        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"绘图任务已处理完成。\"}}\n\n",
                        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":14}}\n\n",
                        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
                    )
                };
                ([(header::CONTENT_TYPE, "text/event-stream")], sse)
            }
        }),
    ))
    .await;

    // Register OpenAI, Gemini, and Anthropic providers
    let (_, _, oai_p) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/providers",
        Some(&ta.cookie),
        Some(json!({
            "name": "OpenAI Images",
            "provider_type": "openai",
            "base_url": format!("{oai_img_url}/v1"),
            "model": "gpt-image-1",
            "api_key": "sk-oai-img-key",
            "proxy_mode": "direct",
            "is_default": false
        })),
    )
    .await;
    let oai_id = oai_p["id"].as_str().unwrap().to_string();

    let (_, _, gem_p) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/providers",
        Some(&ta.cookie),
        Some(json!({
            "name": "Gemini Native Image",
            "provider_type": "gemini",
            "base_url": gem_img_url,
            "model": "gemini-2.5-flash-image-preview",
            "api_key": "gem-img-key",
            "proxy_mode": "direct",
            "is_default": false
        })),
    )
    .await;
    let gem_id = gem_p["id"].as_str().unwrap().to_string();

    let (_, _, ant_p) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/providers",
        Some(&ta.cookie),
        Some(json!({
            "name": "Anthropic Chat",
            "provider_type": "anthropic",
            "base_url": claude_url,
            "model": "claude-sonnet-4-20250514",
            "api_key": "sk-ant-key",
            "proxy_mode": "direct",
            "is_default": true
        })),
    )
    .await;
    let ant_id = ant_p["id"].as_str().unwrap().to_string();

    // 4. OpenAI image task succeeds and produces encrypted downloadable asset
    let (st, _, task_oai) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/images/tasks",
        Some(&ta.cookie),
        Some(json!({
            "provider_id": oai_id,
            "model_id": "gpt-image-1",
            "prompt": "Minimalist server rack illustration",
            "sync_wait": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "task_oai: {task_oai}");
    assert_eq!(task_oai["task"]["status"], "succeeded");
    assert_eq!(task_oai["task"]["assets"].as_array().unwrap().len(), 1);

    // 5. Gemini native image task succeeds
    let (st, _, task_gem) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/images/tasks",
        Some(&ta.cookie),
        Some(json!({
            "provider_id": gem_id,
            "model_id": "gemini-2.5-flash-image-preview",
            "prompt": "Dark network topology diagram",
            "sync_wait": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "task_gem: {task_gem}");
    assert_eq!(task_gem["task"]["status"], "succeeded");
    assert_eq!(task_gem["task"]["assets"].as_array().unwrap().len(), 1);

    // 6. Direct image generation on Anthropic MUST fail honestly with CAPABILITY_NOT_SUPPORTED!
    let (st, _, task_ant) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/images/tasks",
        Some(&ta.cookie),
        Some(json!({
            "provider_id": ant_id,
            "model_id": "claude-sonnet-4-20250514",
            "prompt": "Draw a logo",
            "sync_wait": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "Anthropic image gen must fail cleanly: {task_ant}");
    assert!(
        task_ant.to_string().contains("CAPABILITY_NOT_SUPPORTED"),
        "must return explicit CAPABILITY_NOT_SUPPORTED: {task_ant}"
    );

    // 7. In Anthropic chat WITHOUT cross-provider authorization, `generate_image` tool fails with CAPABILITY_NOT_SUPPORTED
    let (st, ev_blocked) = sse_post_events(
        &ta.app,
        "/api/v1/ai/chat",
        &ta.cookie,
        json!({
            "provider_id": ant_id,
            "messages": [{ "role": "user", "content": "请帮我画一张集群架构图" }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        ev_blocked.iter().any(|e| e["type"] == "tool_result"
            && e["name"] == "generate_image"
            && e["ok"] == false
            && e["preview"].as_str().unwrap_or("").contains("CAPABILITY_NOT_SUPPORTED")),
        "expected CAPABILITY_NOT_SUPPORTED before delegation auth, events={ev_blocked:?}"
    );

    // 8. Authorize cross-provider delegation for `image_gen` -> OpenAI gpt-image-1
    let (st, _, _) = json_req(
        &ta.app,
        "PUT",
        "/api/v1/ai/routing/scenarios",
        Some(&ta.cookie),
        Some(json!({
            "scenario": "image_gen",
            "strategy": "manual",
            "primary_provider_id": oai_id,
            "primary_model_id": "gpt-image-1",
            "allow_cross_provider": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Now Anthropic chat delegates `generate_image` cleanly to OpenAI and emits file_created!
    let (st, ev_delegated) = sse_post_events(
        &ta.app,
        "/api/v1/ai/chat",
        &ta.cookie,
        json!({
            "provider_id": ant_id,
            "messages": [{ "role": "user", "content": "请帮我生成一张集群架构图" }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        ev_delegated.iter().any(|e| e["type"] == "image_generation_start" && e["delegated"] == true),
        "expected delegated image_generation_start, events={ev_delegated:?}"
    );
    assert!(
        ev_delegated.iter().any(|e| e["type"] == "file_created"),
        "expected file_created event after delegated generation, events={ev_delegated:?}"
    );
}

/// Test 4 (Upgrade 2): Structured Budget Errors & Concurrent Atomic Reservations,
/// Model Capabilities & Versioned USD/CNY Pricing, Remote MCP Governance,
/// Versioned Prompts + Secret-Scrubbed Memory, Session Compaction/Branching & Logs.
#[tokio::test]
async fn t4_budgets_concurrency_mcp_prompts_memory_compaction_and_branching() {
    let ta = setup_app().await;

    // 1. Concurrent atomic budget reservation test (proves zero overshoot under parallel load!)
    let (st, _, _) = json_req(
        &ta.app,
        "PUT",
        "/api/v1/ai/budgets",
        Some(&ta.cookie),
        Some(json!({
            "scope": "user",
            "scope_id": "admin",
            "max_total_tokens": 1000,
            "warn_thresholds": [50, 80, 90, 100],
            "enabled": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Launch 10 concurrent reservations of 250 tokens each -> at most 4 (1000 tokens) can succeed!
    let mut handles = Vec::new();
    for i in 0..10 {
        let db = ta.state.db.clone();
        handles.push(tokio::spawn(async move {
            budgets::reserve_turn_budget(
                &db,
                &format!("task-{i}"),
                "sess-concurrent",
                "admin",
                "prov-1",
                "gpt-4.1",
                250,
                0.0,
            )
            .await
        }));
    }
    let mut succeeded = 0usize;
    let mut user_budget_errors = 0usize;
    let mut alerts_seen = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok((_, alerts)) => {
                succeeded += 1;
                alerts_seen += alerts.len();
            }
            Err(sge) => {
                assert_eq!(sge.code.as_str(), "USER_BUDGET_EXCEEDED");
                assert_eq!(sge.settings_path, "ai_admin:budgets");
                user_budget_errors += 1;
            }
        }
    }
    assert_eq!(succeeded, 4, "atomic reservation MUST allow exactly 4x250=1000 tokens");
    assert_eq!(user_budget_errors, 6, "remaining 6 concurrent requests MUST fail with USER_BUDGET_EXCEEDED");
    assert!(alerts_seen >= 1, "expected 50/80/90/100% threshold alert(s)");

    // Clear user budget so subsequent chat tests proceed
    let (st, _, _) = json_req(
        &ta.app,
        "PUT",
        "/api/v1/ai/budgets",
        Some(&ta.cookie),
        Some(json!({ "scope": "user", "scope_id": "admin", "enabled": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2. Model Registry + 4-Tier Capability Precedence + Versioned USD/CNY Pricing
    let mock_oai = spawn_mock_server(Router::new().route(
        "/v1/chat/completions",
        post(|| async { ([(header::CONTENT_TYPE, "text/event-stream")], openai_text_sse("OK")) }),
    ))
    .await;
    let (_, _, prov) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/providers",
        Some(&ta.cookie),
        Some(json!({
            "name": "Pricing Provider",
            "provider_type": "openai",
            "base_url": format!("{mock_oai}/v1"),
            "model": "gpt-4.1",
            "api_key": "sk-price-key",
            "proxy_mode": "direct",
            "is_default": true
        })),
    )
    .await;
    let prov_id = prov["id"].as_str().unwrap().to_string();

    let (st, _, m_res) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/models",
        Some(&ta.cookie),
        Some(json!({
            "provider_id": prov_id,
            "model_id": "custom-ops-model",
            "display_name": "Custom Ops Model",
            "context_window": 256000,
            "starred": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let model_pk = m_res["id"].as_str().unwrap().to_string();

    let (st, _, _) = json_req(
        &ta.app,
        "PUT",
        &format!("/api/v1/ai/models/{model_pk}/capabilities"),
        Some(&ta.cookie),
        Some(json!({
            "capabilities": {
                "vision": "supported",
                "image_generation": "unsupported"
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, p1) = json_req(
        &ta.app,
        "PUT",
        &format!("/api/v1/ai/models/{model_pk}/pricing"),
        Some(&ta.cookie),
        Some(json!({ "input_price": 2.5, "output_price": 10.0, "currency": "USD" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(p1["price"]["version"], 1);

    let (st, _, p2) = json_req(
        &ta.app,
        "PUT",
        &format!("/api/v1/ai/models/{model_pk}/pricing"),
        Some(&ta.cookie),
        Some(json!({ "input_price": 18.0, "output_price": 72.0, "currency": "CNY" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(p2["price"]["version"], 2);
    assert_eq!(p2["price"]["currency"], "CNY");

    // 3. Remote MCP Governance: stdio blocked, SSRF enforced, mock JSON-RPC discovery works
    let (st, _, _) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/mcp/servers",
        Some(&ta.cookie),
        Some(json!({
            "name": "Evil Stdio MCP",
            "transport": "stdio",
            "base_url": "http://example.com"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "stdio MCP transport MUST be rejected");

    let mcp_url = spawn_mock_server(Router::new().route(
        "/rpc",
        post(|headers: HeaderMap, Json(msg): Json<Value>| async move {
            use axum::response::IntoResponse;
            if msg["method"] == "initialize" {
                return ([("mcp-session-id","probe-session")], Json(json!({
                    "jsonrpc":"2.0","id":msg["id"],
                    "result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},
                        "serverInfo":{"name":"fixture","version":"1"}}
                }))).into_response();
            }
            assert_eq!(headers["mcp-session-id"], "probe-session");
            assert_eq!(headers["mcp-protocol-version"], "2025-06-18");
            if msg["method"] == "notifications/initialized" {
                return StatusCode::ACCEPTED.into_response();
            }
            assert_eq!(msg["method"], "tools/list");
            let page = if msg["params"]["cursor"].is_null() {
                json!({"tools":[{"name":"prometheus_labels","inputSchema":{"type":"object"}}],
                    "nextCursor":"continue"})
            } else {
                assert_eq!(msg["params"]["cursor"], "continue");
                json!({"tools":[{
                    "name": "prometheus_query",
                    "description": "Run read-only PromQL query",
                    "inputSchema": { "type": "object", "properties": { "query": { "type": "string" } } }
                }]})
            };
            Json(json!({"jsonrpc":"2.0","id":msg["id"],"result":page})).into_response()
        }),
    ))
    .await;

    // Without 127.0.0.1 allowlisted, MCP creation fails SSRF!
    let (st, _, _) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/mcp/servers",
        Some(&ta.cookie),
        Some(json!({
            "name": "Local Prom MCP",
            "transport": "streamable_http",
            "base_url": format!("{mcp_url}/rpc")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "private MCP URL must fail SSRF before allowlist");

    // Allowlist 127.0.0.1 via REST API then add & test MCP
    let (st, _, _) = json_req(
        &ta.app,
        "PUT",
        "/api/v1/ai/security/lan-allowlist",
        Some(&ta.cookie),
        Some(json!({ "entries": ["127.0.0.1"] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, mcp_srv) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/mcp/servers",
        Some(&ta.cookie),
        Some(json!({
            "name": "Local Prom MCP",
            "transport": "streamable_http",
            "base_url": format!("{mcp_url}/rpc")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let mcp_id = mcp_srv["server"]["id"].as_str().unwrap().to_string();

    let (st, _, mcp_test) = json_req(
        &ta.app,
        "POST",
        &format!("/api/v1/ai/mcp/servers/{mcp_id}/test"),
        Some(&ta.cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "mcp_test: {mcp_test}");
    assert_eq!(mcp_test["ok"], true);
    assert_eq!(mcp_test["protocol_version"], "2025-06-18");
    assert_eq!(mcp_test["discovered_tools"], 2);

    let (st, _, tools_reg) = json_req(
        &ta.app,
        "GET",
        "/api/v1/ai/tools",
        Some(&ta.cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        tools_reg["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"]
                .as_str()
                .unwrap_or("")
                .ends_with("__prometheus_query")
                && t["source"] == "mcp"
                && t["enabled"] == false
                && t["approval_policy"] == "require_approval"),
        "MCP tool should appear namespaced with require_approval in unified tool registry: {tools_reg}"
    );

    // 4. Versioned Prompt Templates (publish v1, v2, restore v1) & Secret-Scrubbed Memory
    let (st, _, pr1) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/prompts",
        Some(&ta.cookie),
        Some(json!({
            "slug": "sre-checklist",
            "name": "SRE Checklist",
            "category": "ops_agent",
            "content": "Version 1 checklist for {{host}}",
            "variables": ["host"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pr1["prompt"]["version"], 1);
    let pr1_id = pr1["prompt"]["id"].as_str().unwrap().to_string();

    let (st, _, pr2) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/prompts",
        Some(&ta.cookie),
        Some(json!({
            "slug": "sre-checklist",
            "name": "SRE Checklist",
            "category": "ops_agent",
            "content": "Version 2 checklist for {{host}}",
            "variables": ["host"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pr2["prompt"]["version"], 2);

    let (st, _, _) = json_req(
        &ta.app,
        "POST",
        &format!("/api/v1/ai/prompts/{pr1_id}/restore"),
        Some(&ta.cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Secret-scrubbed long-term memory MUST reject API keys & PEM private keys!
    let (st, _, _) = json_req(
        &ta.app,
        "PUT",
        "/api/v1/ai/preferences",
        Some(&ta.cookie),
        Some(json!({
            "memory_enabled": true,
            "memory_items": [{
                "id": "m1",
                "key": "prod_key",
                "value": "sk-proj-1234567890abcdef1234567890",
                "updated_at": "2026-12-18T00:00:00Z"
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "secret in memory item MUST be rejected");

    let (st, _, pref_ok) = json_req(
        &ta.app,
        "PUT",
        "/api/v1/ai/preferences",
        Some(&ta.cookie),
        Some(json!({
            "currency": "CNY",
            "memory_enabled": true,
            "memory_items": [{
                "id": "m2",
                "key": "rollback_pref",
                "value": "每次变更建议都先给出完整回滚命令",
                "updated_at": "2026-12-18T00:00:00Z"
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pref_ok["preferences"]["currency"], "CNY");

    // 5. Session Branching, Context Compaction & AI Request Logs
    let (st, _, sess) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/sessions",
        Some(&ta.cookie),
        Some(json!({ "title": "Long Diagnosis", "scope_mode": "single", "host_ids": [] })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid = sess["id"].as_str().unwrap().to_string();

    // Seed 10 messages into this session
    let sid_c = sid.clone();
    ta.state
        .db
        .with_conn(move |c| {
            for i in 0..10 {
                let role = if i % 2 == 0 { "user" } else { "assistant" };
                c.execute(
                    "INSERT INTO ai_messages(id, session_id, role, content, tools_json, proposal_ids_json, created_at)
                     VALUES(?1, ?2, ?3, ?4, '[]', '[]', ?5)",
                    rusqlite::params![
                        format!("msg-{i:02}"),
                        sid_c,
                        role,
                        format!("Message number {i} diagnostic detail"),
                        format!("2026-12-18T10:00:{i:02}Z")
                    ],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();

    // Branch up to msg-05 (should copy 6 messages: 00..=05)
    let (st, _, br) = json_req(
        &ta.app,
        "POST",
        &format!("/api/v1/ai/sessions/{sid}/branch"),
        Some(&ta.cookie),
        Some(json!({ "from_message_id": "msg-05", "title": "Branch A" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(br["copied_messages"], 6);

    // Compact original 10-message session -> compacts 6 older messages, keeps 4 recent + 1 summary = 5
    let (st, _, cmp) = json_req(
        &ta.app,
        "POST",
        &format!("/api/v1/ai/sessions/{sid}/compact"),
        Some(&ta.cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cmp["compacted_messages"], 6);
    assert_eq!(cmp["remaining_messages"], 5);

    // Trigger 1 real chat turn and verify ai_request_logs records telemetry
    let (st, _) = sse_post_events(
        &ta.app,
        "/api/v1/ai/chat",
        &ta.cookie,
        json!({
            "provider_id": prov_id,
            "messages": [{ "role": "user", "content": "ping" }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, logs) = json_req(
        &ta.app,
        "GET",
        "/api/v1/ai/request-logs?limit=20",
        Some(&ta.cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !logs["logs"].as_array().unwrap().is_empty(),
        "expected telemetry rows in ai_request_logs"
    );
}

/// Test 5 (v2.0.1 regression): Same-provider automatic image delegation for `gemini-4-neon`
/// on Gemini (including 404 model-alias fallback) AND lazy same-provider `/v1/models` sync
/// + custom header forwarding on Nexus (`nano-banana`), without leaking across providers.
#[tokio::test]
async fn t5_same_provider_image_delegation_and_lazy_sync() {
    use axum::extract::Path as AxumPath;
    use axum::response::IntoResponse;

    let ta = setup_app().await;
    let png_b64 = B64.encode(TINY_PNG);

    // ── Scenario A: Gemini provider running `gemini-4-neon` (un-synced, no routing rules) ──
    let gem_chat_step = Arc::new(AtomicUsize::new(0));
    let gem_seen_actions = Arc::new(Mutex::new(Vec::<String>::new()));
    let gs = gem_chat_step.clone();
    let ga = gem_seen_actions.clone();
    let png_gem = png_b64.clone();
    let gem_url = spawn_mock_server(Router::new().route(
        "/v1beta/models/{model_action}",
        post(move |AxumPath(model_action): AxumPath<String>| {
            let step = gs.clone();
            let seen = ga.clone();
            let b64 = png_gem.clone();
            async move {
                seen.lock().await.push(model_action.clone());
                if model_action == "gemini-4-neon:streamGenerateContent" {
                    let s = step.fetch_add(1, Ordering::SeqCst);
                    let sse = if s == 0 {
                        format!(
                            "data: {}\n\n",
                            json!({
                                "candidates": [{
                                    "content": {
                                        "role": "model",
                                        "parts": [{
                                            "functionCall": {
                                                "name": "generate_image",
                                                "args": { "prompt": "OpsLink dark cluster topology" }
                                            }
                                        }]
                                    },
                                    "finishReason": "STOP"
                                }]
                            })
                        )
                    } else {
                        format!(
                            "data: {}\n\n",
                            json!({
                                "candidates": [{
                                    "content": {
                                        "role": "model",
                                        "parts": [{ "text": "已为您生成拓扑图。" }]
                                    },
                                    "finishReason": "STOP"
                                }]
                            })
                        )
                    };
                    return ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response();
                }
                // Simulate 404 on preview alias -> must automatically retry `gemini-2.5-flash-image`!
                if model_action == "gemini-2.5-flash-image-preview:generateContent" {
                    return (StatusCode::NOT_FOUND, "model not found").into_response();
                }
                if model_action == "gemini-2.5-flash-image:generateContent" {
                    return Json(json!({
                        "candidates": [{
                            "content": {
                                "parts": [
                                    { "text": "Generated via fallback alias" },
                                    { "inlineData": { "mimeType": "image/png", "data": b64 } }
                                ]
                            }
                        }]
                    }))
                    .into_response();
                }
                (StatusCode::BAD_REQUEST, format!("unexpected action {model_action}")).into_response()
            }
        }),
    ))
    .await;

    let (st, _, gem_prov) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/providers",
        Some(&ta.cookie),
        Some(json!({
            "name": "Gemini 4 Neon",
            "provider_type": "gemini",
            "base_url": gem_url,
            "model": "gemini-4-neon",
            "api_key": "gem-neon-secret",
            "proxy_mode": "direct",
            "is_default": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let gem_prov_id = gem_prov["id"].as_str().unwrap().to_string();

    let (st, events) = sse_post_events(
        &ta.app,
        "/api/v1/ai/chat",
        &ta.cookie,
        json!({
            "provider_id": gem_prov_id,
            "messages": [{ "role": "user", "content": "帮我画一张集群拓扑图" }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        events
            .iter()
            .any(|e| e["type"] == "tool_result" && e["name"] == "generate_image" && e["ok"] == true),
        "gemini-4-neon on Gemini provider must auto-delegate to same-provider Gemini image model; events={events:?}"
    );
    assert!(
        events.iter().any(|e| e["type"] == "image_generation_complete"
            && e["task"]["status"] == "succeeded"),
        "expected image_generation_complete SSE event; events={events:?}"
    );
    let actions = gem_seen_actions.lock().await.clone();
    assert!(
        actions.iter().any(|a| a == "gemini-2.5-flash-image-preview:generateContent")
            && actions.iter().any(|a| a == "gemini-2.5-flash-image:generateContent"),
        "expected 404 fallback from preview to gemini-2.5-flash-image; seen={actions:?}"
    );

    // ── Scenario B: Nexus gateway running `gemini-4-neon` (un-synced -> lazy `/v1/models` -> `nano-banana`) ──
    let nex_step = Arc::new(AtomicUsize::new(0));
    let nex_img_seen = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let ns = nex_step.clone();
    let ni = nex_img_seen.clone();
    let png_nex = png_b64.clone();
    let nex_url = spawn_mock_server(
        Router::new()
            .route(
                "/v1/models",
                get(|| async {
                    Json(json!({
                        "data": [
                            { "id": "gemini-4-neon" },
                            { "id": "nano-banana" }
                        ]
                    }))
                }),
            )
            .route(
                "/v1/chat/completions",
                post(move |_body: Json<Value>| {
                    let s = ns.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let sse = if s == 0 {
                            format!(
                                "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                                json!({
                                    "choices": [{
                                        "index": 0,
                                        "delta": {
                                            "tool_calls": [{
                                                "index": 0,
                                                "id": "call_nex_img_1",
                                                "type": "function",
                                                "function": {
                                                    "name": "generate_image",
                                                    "arguments": "{\"prompt\":\"Minimalist server icon\"}"
                                                }
                                            }]
                                        }
                                    }]
                                }),
                                json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})
                            )
                        } else {
                            format!(
                                "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                                json!({"choices": [{"index": 0, "delta": {"content": "Nexus 绘图已完成。"}}]}),
                                json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
                            )
                        };
                        ([(header::CONTENT_TYPE, "text/event-stream")], sse)
                    }
                }),
            )
            .route(
                "/v1/images/generations",
                post(move |headers: HeaderMap, Json(body): Json<Value>| {
                    let seen = ni.clone();
                    let b64 = png_nex.clone();
                    async move {
                        let model = body["model"].as_str().unwrap_or("").to_string();
                        let trace = headers
                            .get("x-nexus-trace")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        seen.lock().await.push((model, trace));
                        Json(json!({
                            "created": 1766000000,
                            "data": [{ "b64_json": b64, "revised_prompt": "Nexus nano-banana render" }]
                        }))
                    }
                }),
            ),
    )
    .await;

    let (st, _, nex_prov) = json_req(
        &ta.app,
        "POST",
        "/api/v1/ai/providers",
        Some(&ta.cookie),
        Some(json!({
            "name": "Nexus Gateway",
            "provider_type": "nexus",
            "base_url": format!("{nex_url}/v1"),
            "model": "gemini-4-neon",
            "api_key": "sk-nx-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "custom_headers": { "x-nexus-trace": "ok-hdr" },
            "proxy_mode": "direct",
            "is_default": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let nex_prov_id = nex_prov["id"].as_str().unwrap().to_string();

    let (st, events) = sse_post_events(
        &ta.app,
        "/api/v1/ai/chat",
        &ta.cookie,
        json!({
            "provider_id": nex_prov_id,
            "messages": [{ "role": "user", "content": "画一个极简服务器图标" }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        events
            .iter()
            .any(|e| e["type"] == "tool_result" && e["name"] == "generate_image" && e["ok"] == true),
        "Nexus un-synced provider must lazily sync /v1/models, find nano-banana, and succeed; events={events:?}"
    );
    let img_calls = nex_img_seen.lock().await.clone();
    assert_eq!(
        img_calls,
        vec![("nano-banana".to_string(), "ok-hdr".to_string())],
        "expected nano-banana image call with decrypted custom header"
    );
}
