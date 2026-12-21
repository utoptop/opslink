use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use http_body_util::BodyExt;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;

use aegis_ssh::build_router;
use aegis_ssh::config::Config;
use aegis_ssh::db::Database;
use aegis_ssh::state::AppState;

/// In-process real `russh` server recording every executed command and returning a
/// secret-bearing output to verify automatic redaction before LLM ingestion.
#[derive(Clone)]
struct Phase3SshServer {
    executed_commands: Arc<Mutex<Vec<String>>>,
}

impl server::Server for Phase3SshServer {
    type Handler = Self;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
}

impl server::Handler for Phase3SshServer {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        if user == "ops" && password == "phase3-pass" {
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).into_owned();
        session.channel_success(channel)?;

        if cmd.contains("===AEGIS_CPU===") {
            let out = "===AEGIS_OS===\nLinux p3-node 6.8.0 x86_64\n\
                       ===AEGIS_UPTIME===\n5000.0 10000.0\n\
                       ===AEGIS_CPU===\ncpu 100 0 50 850 0 0 0 0 0 0\n\
                       ===AEGIS_LOAD===\n0.91 0.80 0.70 1/100 12\n\
                       ===AEGIS_MEM===\nMemTotal: 4000000 kB\nMemAvailable: 1000000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n\
                       ===AEGIS_DISK===\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 10000000 9100000 900000 91% /\n\
                       ===AEGIS_NET===\nInter-| Receive | Transmit\n eth0: 1000 1 0 0 0 0 0 0 1000 1 0 0 0 0 0 0\n\
                       ===AEGIS_PORTS===\nNetid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n\
                       ===AEGIS_DOCKER===\nDOCKER_NONE\n";
            session.data(channel, out.as_bytes().to_vec())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
            return Ok(());
        }

        self.executed_commands.lock().await.push(cmd.clone());

        if cmd.starts_with("df ") {
            let out = "Filesystem Size Used Avail Use% Mounted on\n\
                       /dev/vda1 10G 9.1G 900M 91% /\n\
                       LEAKED_KEY=sk-proj-secret1234567890abcdef123456\n";
            session.data(channel, out.as_bytes().to_vec())?;
            session.exit_status_request(channel, 0)?;
        } else if cmd == "sysctl -n net.core.somaxconn" {
            session.data(channel, b"4096\n".to_vec())?;
            session.exit_status_request(channel, 0)?;
        } else if cmd.contains("sysctl -w net.core.somaxconn=4096") {
            session.data(channel, b"net.core.somaxconn = 4096\n".to_vec())?;
            session.exit_status_request(channel, 0)?;
        } else {
            session.data(channel, format!("RAN: {cmd}\n").into_bytes())?;
            session.exit_status_request(channel, 0)?;
        }
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

/// Real local Gemini + OpenAI SSE mock gateway verifying request headers, system prompt injection,
/// redacted tool responses, and multi-round Function Calling / Tools.
#[derive(Clone)]
struct LlmGatewayState {
    gemini_rounds: Arc<AtomicUsize>,
    openai_rounds: Arc<AtomicUsize>,
    saw_snapshot_in_gemini: Arc<AtomicUsize>,
    saw_redacted_tool_output: Arc<AtomicUsize>,
    saw_blocked_rm_result: Arc<AtomicUsize>,
}

async fn gemini_list_models(headers: HeaderMap) -> impl IntoResponse {
    let key = headers
        .get("x-goog-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if key != "gemini-test-secret-key" {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "bad key" })),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        Json(json!({
            "models": [
                {
                    "name": "models/text-embedding-004",
                    "displayName": "Text Embedding 004",
                    "supportedGenerationMethods": ["embedContent"]
                },
                {
                    "name": "models/gemini-2.5-flash",
                    "displayName": "Gemini 2.5 Flash",
                    "inputTokenLimit": 1048576,
                    "supportedGenerationMethods": ["generateContent"]
                },
                {
                    "name": "models/gemini-2.5-pro",
                    "displayName": "Gemini 2.5 Pro",
                    "inputTokenLimit": 1048576,
                    "supportedGenerationMethods": ["generateContent"]
                }
            ]
        })),
    )
        .into_response()
}

async fn gemini_model_info(headers: HeaderMap) -> impl IntoResponse {
    let key = headers
        .get("x-goog-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if key != "gemini-test-secret-key" {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "bad key" })),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        Json(json!({ "name": "models/gemini-2.5-flash" })),
    )
        .into_response()
}

async fn gemini_stream(
    AxumState(st): AxumState<LlmGatewayState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let key = headers
        .get("x-goog-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if key != "gemini-test-secret-key" {
        return (StatusCode::UNAUTHORIZED, "bad gemini key").into_response();
    }

    let round = st.gemini_rounds.fetch_add(1, Ordering::SeqCst);
    let body_str = body.to_string();

    if round == 0 {
        if body_str.contains("AUTO-INJECTED REDACTED HOST MONITOR SNAPSHOT")
            && body_str.contains("p3-node")
        {
            st.saw_snapshot_in_gemini.fetch_add(1, Ordering::SeqCst);
        }
        // Round 0: call L0 allowed command + L0 disallowed write command!
        let sse = format!(
            "data: {}\n\n",
            json!({
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [
                            {
                                "functionCall": {
                                    "name": "run_readonly_check",
                                    "args": { "command": "df -h" }
                                },
                                "thoughtSignature": "sig-round-0"
                            },
                            {
                                "functionCall": {
                                    "name": "run_readonly_check",
                                    "args": { "command": "rm -rf /tmp/evil" }
                                }
                            }
                        ]
                    }
                }]
            })
        );
        return ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response();
    }

    if round == 1 {
        // Verify tool output redaction & blocked rm!
        if !body_str.contains("sk-proj-secret1234567890abcdef123456")
            && body_str.contains("[REDACTED_API_KEY]")
        {
            st.saw_redacted_tool_output.fetch_add(1, Ordering::SeqCst);
        }
        if body_str.contains("\"blocked\":true") {
            st.saw_blocked_rm_result.fetch_add(1, Ordering::SeqCst);
        }
        // Round 1: propose L1 tuning action!
        let sse = format!(
            "data: {}\n\n",
            json!({
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [{
                            "functionCall": {
                                "id": "native-change-1",
                                "name": "propose_action",
                                "args": {
                                    "title": "Increase socket backlog somaxconn",
                                    "reason": "High connection load observed in snapshot",
                                    "action_kind": "sysctl_tune",
                                    "command": "sysctl -w net.core.somaxconn=4096",
                                    "risk_level": "medium",
                                    "rollback_plan": "sysctl -w net.core.somaxconn=128"
                                }
                            }
                        }]
                    }
                }]
            })
        );
        return ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response();
    }

    // After durable execution only. There must be one paired functionResponse and no fake user prompt.
    assert_eq!(round, 2);
    assert!(body_str.contains("sig-round-0"));
    assert!(body_str.contains("net.core.somaxconn = 4096"));
    assert!(body_str.contains("execution_id"));
    assert!(body_str.contains("\\\"passed\\\":true") || body_str.contains("\"passed\":true"));
    assert_eq!(body_str.matches("execution_id").count(), 1);
    assert_eq!(
        body_str.matches("native-change-1").count(),
        3,
        "native ID in request, response and execution result"
    );
    // Round 2: final streaming explanation
    let sse = format!(
        "data: {}\n\ndata: {}\n\n",
        json!({
            "candidates": [{
                "content": { "role": "model", "parts": [{ "text": "Diagnosis complete. " }] }
            }]
        }),
        json!({
            "candidates": [{
                "content": { "role": "model", "parts": [{ "text": "Resource rechecked." }] }
            }]
        })
    );
    ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
}

async fn openai_models(headers: HeaderMap) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != "Bearer openai-test-secret-key" {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "bad key" })),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        Json(json!({
            "data": [
                { "id": "text-embedding-3-large", "created": 1710000000, "owned_by": "openai" },
                { "id": "gpt-4o", "created": 1715000000, "owned_by": "openai" },
                { "id": "gpt-4.1", "created": 1744000000, "owned_by": "openai" }
            ]
        })),
    )
        .into_response()
}

async fn openai_chat_stream(
    AxumState(st): AxumState<LlmGatewayState>,
    headers: HeaderMap,
    Json(_body): Json<Value>,
) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != "Bearer openai-test-secret-key" {
        return (StatusCode::UNAUTHORIZED, "bad openai key").into_response();
    }

    let round = st.openai_rounds.fetch_add(1, Ordering::SeqCst);
    if round == 0 {
        let args_str = json!({
            "title": "Restart nginx service",
            "reason": "Reload updated TLS ciphers",
            "action_kind": "shell_command",
            "command": "systemctl restart nginx",
            "risk_level": "high",
            "rollback_plan": "Restore previous /etc/nginx/nginx.conf and reload"
        })
        .to_string();
        let half = args_str.len() / 2;
        let sse = format!(
            "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
            json!({
                "choices": [{
                    "delta": {
                        "tool_calls": [{
                            "index": 0,
                            "id": "call_oa_1",
                            "type": "function",
                            "function": { "name": "propose_action", "arguments": &args_str[..half] }
                        }]
                    }
                }]
            }),
            json!({
                "choices": [{
                    "delta": {
                        "tool_calls": [{
                            "index": 0,
                            "function": { "arguments": &args_str[half..] }
                        }]
                    }
                }]
            })
        );
        return ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response();
    }

    let sse = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        json!({
            "choices": [{ "delta": { "content": "Staged nginx restart proposal for your approval." } }]
        })
    );
    ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
}

/// Real local forward HTTP proxy verifying `Proxy-Authorization` credentials and forwarding to upstream.
async fn run_local_http_proxy(
    listener: TcpListener,
    expected_basic_user_pass: String,
    hit_counter: Arc<AtomicUsize>,
) {
    let expected_header = format!("Basic {}", B64.encode(expected_basic_user_pass.as_bytes()));
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let expected_hdr = expected_header.clone();
        let counter = hit_counter.clone();
        let client = client.clone();

        tokio::spawn(async move {
            use hyper::server::conn::http1;
            use hyper::service::service_fn;
            use hyper_util::rt::TokioIo;

            let io = TokioIo::new(stream);
            let _ = http1::Builder::new()
                .serve_connection(
                    io,
                    service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let expected_hdr = expected_hdr.clone();
                        let counter = counter.clone();
                        let client = client.clone();
                        async move {
                            let auth = req
                                .headers()
                                .get(header::PROXY_AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            if auth != expected_hdr {
                                return Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                                        .body(Body::from("proxy auth required"))
                                        .unwrap(),
                                );
                            }

                            counter.fetch_add(1, Ordering::SeqCst);
                            let target_uri = req.uri().to_string();
                            let method =
                                reqwest::Method::from_bytes(req.method().as_str().as_bytes())
                                    .unwrap_or(reqwest::Method::GET);
                            let mut fwd = client.request(method, &target_uri);
                            for (k, v) in req.headers() {
                                if k != header::PROXY_AUTHORIZATION && k != header::HOST {
                                    fwd = fwd.header(k.as_str(), v.as_bytes());
                                }
                            }
                            let body_bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes())
                                .unwrap_or_default();
                            if !body_bytes.is_empty() {
                                fwd = fwd.body(body_bytes);
                            }

                            match fwd.send().await {
                                Ok(up) => {
                                    let status = up.status().as_u16();
                                    let ct = up
                                        .headers()
                                        .get(header::CONTENT_TYPE)
                                        .and_then(|v| v.to_str().ok())
                                        .unwrap_or("application/json")
                                        .to_string();
                                    let bytes = up.bytes().await.unwrap_or_default();
                                    Ok(hyper::Response::builder()
                                        .status(status)
                                        .header(header::CONTENT_TYPE, ct)
                                        .body(Body::from(bytes))
                                        .unwrap())
                                }
                                Err(e) => Ok(hyper::Response::builder()
                                    .status(StatusCode::BAD_GATEWAY)
                                    .body(Body::from(format!("proxy forward err: {e}")))
                                    .unwrap()),
                            }
                        }
                    }),
                )
                .await;
        });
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

async fn sse_post_events(
    app: &Router,
    uri: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Vec<Value>) {
    let mut b = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::COOKIE, cookie);
    if uri.ends_with("/approve") {
        b = b.header("x-opslink-confirm", uri.split('/').nth_back(1).unwrap());
    }
    let req = if let Some(v) = body {
        b = b.header(header::CONTENT_TYPE, "application/json");
        b.body(Body::from(v.to_string())).unwrap()
    } else {
        b.body(Body::empty()).unwrap()
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    let mut events = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            let trimmed = rest.trim();
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                events.push(val);
            }
        }
    }
    (status, events)
}

#[tokio::test]
async fn phase3_end_to_end_proxy_gemini_openai_redaction_l0_l1_approval_and_audit() {
    let data_dir = TempDir::new().unwrap();

    // 1. Start real in-process SSH server
    let executed_cmds = Arc::new(Mutex::new(Vec::<String>::new()));
    let ssh_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let ssh_cfg = Arc::new(server::Config {
        inactivity_timeout: Some(Duration::from_secs(60)),
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![ssh_key],
        ..Default::default()
    });
    let mut ssh_srv = Phase3SshServer {
        executed_commands: executed_cmds.clone(),
    };
    let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_port = ssh_listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let running = ssh_srv.run_on_socket(ssh_cfg, &ssh_listener);
        let _ = tx.send(running.handle());
        let _ = running.await;
    });
    let ssh_shutdown = rx.await.unwrap();

    // 2. Start local Gemini + OpenAI SSE gateway
    let gw_state = LlmGatewayState {
        gemini_rounds: Arc::new(AtomicUsize::new(0)),
        openai_rounds: Arc::new(AtomicUsize::new(0)),
        saw_snapshot_in_gemini: Arc::new(AtomicUsize::new(0)),
        saw_redacted_tool_output: Arc::new(AtomicUsize::new(0)),
        saw_blocked_rm_result: Arc::new(AtomicUsize::new(0)),
    };
    let gw_router = Router::new()
        .route("/v1beta/models", get(gemini_list_models))
        .route("/v1beta/models/gemini-2.5-flash", get(gemini_model_info))
        .route(
            "/v1beta/models/gemini-2.5-flash:streamGenerateContent",
            post(gemini_stream),
        )
        .route("/v1/models", get(openai_models))
        .route("/v1/chat/completions", post(openai_chat_stream))
        .with_state(gw_state.clone());
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_port = gw_listener.local_addr().unwrap().port();
    let gw_task = tokio::spawn(async move {
        let _ = axum::serve(gw_listener, gw_router).await;
    });

    // 3. Start local authenticated HTTP proxy server
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_hits_c = proxy_hits.clone();
    let proxy_task = tokio::spawn(async move {
        run_local_http_proxy(
            proxy_listener,
            "proxyuser:proxypass".to_string(),
            proxy_hits_c,
        )
        .await;
    });

    // 4. Boot AegisSSH app
    let config = Config {
        bind_addr: "127.0.0.1:0".to_string(),
        data_dir: data_dir.path().to_path_buf(),
        vault_idle_timeout_secs: 600,
        session_ttl_secs: 3600,
        secure_cookie: false,
        monitor_bg_interval_secs: 20,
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
        Some(json!({ "username":"admin","password":"TEST-only-login-292","master_password": "phase3-master-password!" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = set_cookie.unwrap().split(';').next().unwrap().to_string();

    // Add target SSH host
    let (st, _, host) = json_req(
        &app,
        "POST",
        "/api/v1/hosts",
        Some(&cookie),
        Some(json!({
            "name": "p3-node",
            "hostname": "127.0.0.1",
            "port": ssh_port,
            "username": "ops",
            "auth_type": "password",
            "password": "phase3-pass"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let host_id = host["id"].as_str().unwrap().to_string();

    // --- 5. Global Proxy Settings (Vault encrypted, masked in API) + Connectivity Test ---
    let (st, _, settings_res) = json_req(
        &app,
        "PUT",
        "/api/v1/ai/settings",
        Some(&cookie),
        Some(json!({
            "global_proxy_url": format!("http://proxyuser:proxypass@127.0.0.1:{proxy_port}")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(settings_res["has_global_proxy"], true);
    let masked = settings_res["global_proxy_masked"].as_str().unwrap();
    assert!(
        !masked.contains("proxypass"),
        "proxy password must never leak!"
    );
    assert!(masked.contains("proxyuser:***@"));

    // Create Gemini provider with `direct` proxy mode
    let (st, _, gemini_prov) = json_req(
        &app,
        "POST",
        "/api/v1/ai/providers",
        Some(&cookie),
        Some(json!({
            "name": "Gemini Flash",
            "provider_type": "gemini",
            "base_url": format!("http://127.0.0.1:{gw_port}"),
            "model": "gemini-2.5-flash",
            "api_key": "gemini-test-secret-key",
            "proxy_mode": "direct",
            "is_default": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert!(!gemini_prov.to_string().contains("gemini-test-secret-key"));
    let gemini_id = gemini_prov["id"].as_str().unwrap().to_string();

    // Create OpenAI provider with `global` proxy mode (routes through local authenticated HTTP proxy!)
    let (st, _, openai_prov) = json_req(
        &app,
        "POST",
        "/api/v1/ai/providers",
        Some(&cookie),
        Some(json!({
            "name": "GPT-4.1 via Proxy",
            "provider_type": "openai",
            "base_url": format!("http://127.0.0.1:{gw_port}/v1"),
            "model": "gpt-4.1",
            "api_key": "openai-test-secret-key",
            "proxy_mode": "global",
            "is_default": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert!(!openai_prov.to_string().contains("openai-test-secret-key"));
    let openai_id = openai_prov["id"].as_str().unwrap().to_string();

    // Test Gemini (`direct` must NOT hit proxy!)
    let (st, _, t_gem) = json_req(
        &app,
        "POST",
        &format!("/api/v1/ai/providers/{gemini_id}/test"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(t_gem["ok"], true, "gemini connectivity test: {t_gem}");
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 0);

    // Test OpenAI (`global` MUST hit authenticated HTTP proxy!)
    let (st, _, t_oa) = json_req(
        &app,
        "POST",
        &format!("/api/v1/ai/providers/{openai_id}/test"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(t_oa["ok"], true, "openai via proxy test: {t_oa}");
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);

    // Test Model Auto-Discovery: Gemini direct (inline API key) + OpenAI via saved provider_id & global proxy!
    let (st, _, disc_gem) = json_req(
        &app,
        "POST",
        "/api/v1/ai/models/discover",
        Some(&cookie),
        Some(json!({
            "provider_type": "gemini",
            "base_url": format!("http://127.0.0.1:{gw_port}"),
            "api_key": "gemini-test-secret-key",
            "proxy_mode": "direct"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "gemini discover failed: {disc_gem}");
    assert_eq!(disc_gem["recommended"], "gemini-2.5-pro");
    let gem_ids: Vec<&str> = disc_gem["models"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert!(gem_ids.contains(&"gemini-2.5-flash"));
    assert!(!gem_ids.contains(&"text-embedding-004"));
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);

    let (st, _, disc_oa) = json_req(
        &app,
        "POST",
        "/api/v1/ai/models/discover",
        Some(&cookie),
        Some(json!({
            "provider_id": openai_id,
            "provider_type": "openai",
            "proxy_mode": "global"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "openai discover failed: {disc_oa}");
    assert_eq!(disc_oa["recommended"], "gpt-4.1");
    let oa_ids: Vec<&str> = disc_oa["models"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert!(oa_ids.contains(&"gpt-4o"));
    assert!(!oa_ids.contains(&"text-embedding-3-large"));
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 2);

    // --- 6. Gemini Streaming Chat: Auto Snapshot + L0 Redacted Tool + Blocked Write + L1 Proposal ---
    let (st, events) = sse_post_events(
        &app,
        "/api/v1/ai/chat",
        &cookie,
        Some(json!({
            "host_id": host_id,
            "provider_id": gemini_id,
            "messages": [{ "role": "user", "content": "Diagnose disk and network load." }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(gw_state.saw_snapshot_in_gemini.load(Ordering::SeqCst), 1);
    assert_eq!(gw_state.saw_redacted_tool_output.load(Ordering::SeqCst), 1);
    assert_eq!(gw_state.saw_blocked_rm_result.load(Ordering::SeqCst), 1);

    let proposal_evt = events
        .iter()
        .find(|e| e["type"] == "proposal")
        .expect("must emit L1 proposal SSE event");
    let proposal_id = proposal_evt["proposal"]["id"].as_str().unwrap().to_string();
    assert_eq!(proposal_evt["proposal"]["status"], "pending");

    let combined_text: String = events
        .iter()
        .filter(|e| e["type"] == "text")
        .filter_map(|e| e["delta"].as_str())
        .collect();
    assert!(!combined_text.contains("Diagnosis complete."));
    assert_eq!(gw_state.gemini_rounds.load(Ordering::SeqCst), 2);
    let task = events.iter().find(|e| e["type"] == "done").unwrap();
    assert_eq!(task["status"], "waiting_approval", "{events:?}");
    let tid = task["message_id"].as_str().unwrap();

    // CRITICAL L1 INVARIANT: Neither `rm -rf` nor `sysctl -w` was executed before user approval!
    {
        let ran = executed_cmds.lock().await;
        assert!(ran.iter().any(|c| c.starts_with("df ")));
        assert!(!ran.iter().any(|c| c.contains("rm ")));
        assert!(!ran.iter().any(|c| c.contains("sysctl -w")));
    }

    // --- 7. Human Approve Proposal -> Streams SSH Output + Prevents Double-Execution ---
    let url = format!("/api/v1/ai/proposals/{proposal_id}/approve");
    let (unconfirmed, _, _) = json_req(&app, "POST", &url, Some(&cookie), None).await;
    assert_eq!(unconfirmed, StatusCode::BAD_REQUEST);
    let (one, two) = tokio::join!(
        sse_post_events(&app, &url, &cookie, None),
        sse_post_events(&app, &url, &cookie, None)
    );
    let (winner, loser) = if one.0 == StatusCode::OK {
        (one, two)
    } else {
        (two, one)
    };
    assert_eq!(winner.0, StatusCode::OK);
    assert_eq!(loser.0, StatusCode::CONFLICT);
    let exec_events = winner.1;
    let streamed_out: String = exec_events
        .iter()
        .filter(|e| e["type"] == "output")
        .filter_map(|e| e["data"].as_str())
        .collect();
    assert!(streamed_out.contains("net.core.somaxconn = 4096"));
    let done_evt = exec_events.iter().find(|e| e["type"] == "done").unwrap();
    assert_eq!(done_evt["status"], "succeeded");
    assert_eq!(done_evt["exit_code"], 0);

    for _ in 0..80 {
        let (_, _, task) = json_req(
            &app,
            "GET",
            &format!("/api/v1/ai/tasks/{tid}"),
            Some(&cookie),
            None,
        )
        .await;
        if task["status"] == "completed" {
            assert_eq!(task["verification"]["passed"], true);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_, _, task) = json_req(
        &app,
        "GET",
        &format!("/api/v1/ai/tasks/{tid}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(task["status"], "completed", "{task}");
    assert_eq!(gw_state.gemini_rounds.load(Ordering::SeqCst), 3);
    assert_eq!(
        executed_cmds
            .lock()
            .await
            .iter()
            .filter(|v| v.contains("sysctl -w"))
            .count(),
        1
    );
    let session_id = task["session"].as_str().unwrap();
    let (_, _, history) = json_req(
        &app,
        "GET",
        &format!("/api/v1/ai/sessions/{session_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(history["messages"].as_array().unwrap().len(), 2);
    assert!(
        history["messages"][1]["content"]
            .as_str()
            .unwrap()
            .contains("Diagnosis complete.")
    );
    assert!(!history.to_string().contains("sig-round-0"));
    let events_url = format!("/api/v1/ai/tasks/{tid}/events");
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&events_url)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let stream = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let mut cursor = 0;
    for name in [
        "approval.created",
        "approval.approved",
        "execution.queued",
        "execution.started",
        "execution.succeeded",
        "agent.resuming",
        "agent.resumed",
        "agent.verifying",
        "agent.completed",
    ] {
        cursor += stream[cursor..]
            .find(name)
            .unwrap_or_else(|| panic!("{name} missing from {stream}"))
            + name.len();
    }
    let last = stream
        .lines()
        .filter_map(|l| l.strip_prefix("id: "))
        .last()
        .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&events_url)
                .header(header::COOKIE, &cookie)
                .header("last-event-id", last)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
    // Double-approval must be blocked with 409 Conflict!
    let (st_dup, _, _) = json_req(
        &app,
        "POST",
        &format!("/api/v1/ai/proposals/{proposal_id}/approve"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st_dup, StatusCode::CONFLICT);

    // --- 8. OpenAI Streaming Chat via Proxy -> L1 Proposal -> Reject ---
    let (st, oa_events) = sse_post_events(
        &app,
        "/api/v1/ai/chat",
        &cookie,
        Some(json!({
            "host_id": host_id,
            "provider_id": openai_id,
            "messages": [{ "role": "user", "content": "Restart nginx for me." }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // OpenAI used global proxy for both rounds!
    assert!(proxy_hits.load(Ordering::SeqCst) >= 3);

    let oa_prop_id = oa_events
        .iter()
        .find(|e| e["type"] == "proposal")
        .expect("OpenAI must emit proposal")["proposal"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _, rej) = json_req(
        &app,
        "POST",
        &format!("/api/v1/ai/proposals/{oa_prop_id}/reject"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rej["status"], "rejected");
    assert!(
        !executed_cmds
            .lock()
            .await
            .iter()
            .any(|c| c.contains("systemctl restart"))
    );

    // --- 9. Verify Complete Immutable Audit Trail ---
    let (st, _, audit) = json_req(
        &app,
        "GET",
        &format!("/api/v1/audit?host_id={host_id}&limit=50"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let categories: Vec<&str> = audit
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["category"].as_str())
        .collect();
    assert!(categories.contains(&"ai_tool_l0"));
    assert!(categories.contains(&"ai_proposal_created"));
    assert!(categories.contains(&"ai_proposal_approved"));
    assert!(categories.contains(&"ai_proposal_executed"));
    assert!(categories.contains(&"ai_proposal_rejected"));

    // --- 10. Verify Persistent AI Chat Sessions + Multi-Host Fleet Summary ---
    let (st, _, sessions) = json_req(&app, "GET", "/api/v1/ai/sessions", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    let sess_arr = sessions.as_array().unwrap();
    assert!(
        sess_arr.len() >= 2,
        "each chat call without session_id creates a persisted session"
    );
    let first_sid = sess_arr[0]["id"].as_str().unwrap().to_string();

    let (st, _, detail) = json_req(
        &app,
        "GET",
        &format!("/api/v1/ai/sessions/{first_sid}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let msgs = detail["messages"].as_array().unwrap();
    assert_eq!(
        msgs.len(),
        2,
        "must persist both user and assistant messages"
    );
    assert_eq!(msgs[0]["role"], "user");
    assert_eq!(msgs[1]["role"], "assistant");

    let (st, _, fleet) = json_req(
        &app,
        "GET",
        "/api/v1/monitor/fleet?refresh=true",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "fleet summary failed: {fleet}");
    assert_eq!(fleet["total_hosts"], 1);
    assert_eq!(fleet["online_hosts"], 1);
    assert!(
        fleet["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| { a["message"].as_str().unwrap_or("").contains("Disk /") })
    );

    gw_task.abort();
    proxy_task.abort();
    ssh_shutdown.shutdown("phase3 done".into());
}

/// Real in-process Shadowsocks AEAD (`aes-256-gcm`) server used to verify end-to-end encrypted
/// tunneling, target address header framing, and bidirectional HTTP/API transport.
async fn run_local_ss_aead_server(
    listener: TcpListener,
    password: String,
    hit_counter: Arc<AtomicUsize>,
) {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    use hkdf::Hkdf;
    use md5::{Digest as _, Md5};
    use rand::Rng;
    use sha1::Sha1;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn evp_key(pw: &[u8]) -> [u8; 32] {
        let mut out = Vec::with_capacity(32);
        let mut prev: Option<[u8; 16]> = None;
        while out.len() < 32 {
            let mut h = Md5::new();
            if let Some(p) = prev {
                h.update(p);
            }
            h.update(pw);
            let d: [u8; 16] = h.finalize().into();
            out.extend_from_slice(&d);
            prev = Some(d);
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&out[..32]);
        k
    }

    fn derive_subkey(mk: &[u8; 32], salt: &[u8]) -> [u8; 32] {
        let hk = Hkdf::<Sha1>::new(Some(salt), mk);
        let mut okm = [0u8; 32];
        hk.expand(b"ss-subkey", &mut okm).unwrap();
        okm
    }

    fn inc_nonce(n: &mut [u8; 12]) -> [u8; 12] {
        let cur = *n;
        for b in n.iter_mut() {
            let (next, ov) = b.overflowing_add(1);
            *b = next;
            if !ov {
                break;
            }
        }
        cur
    }

    let master_key = evp_key(password.as_bytes());

    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let hits = hit_counter.clone();
        tokio::spawn(async move {
            let (mut ss_r, mut ss_w) = stream.into_split();
            let mut client_salt = [0u8; 32];
            if ss_r.read_exact(&mut client_salt).await.is_err() {
                return;
            }
            let dec_cipher =
                Aes256Gcm::new_from_slice(&derive_subkey(&master_key, &client_salt)).unwrap();
            let mut dec_nonce = [0u8; 12];

            // Read first chunk containing [ATYP][ADDR][PORT] + optional initial payload
            let mut enc_len = [0u8; 18];
            if ss_r.read_exact(&mut enc_len).await.is_err() {
                return;
            }
            let Ok(len_b) = dec_cipher.decrypt(
                &Nonce::from(inc_nonce(&mut dec_nonce)),
                Payload {
                    msg: &enc_len,
                    aad: &[],
                },
            ) else {
                return;
            };
            let first_len = u16::from_be_bytes([len_b[0], len_b[1]]) as usize;
            let mut enc_first = vec![0u8; first_len + 16];
            if ss_r.read_exact(&mut enc_first).await.is_err() {
                return;
            }
            let Ok(first_plain) = dec_cipher.decrypt(
                &Nonce::from(inc_nonce(&mut dec_nonce)),
                Payload {
                    msg: &enc_first,
                    aad: &[],
                },
            ) else {
                return;
            };
            if first_plain.len() < 4 {
                return;
            }

            let (host, port, header_len) = match first_plain[0] {
                0x01 => {
                    let ip = std::net::Ipv4Addr::new(
                        first_plain[1],
                        first_plain[2],
                        first_plain[3],
                        first_plain[4],
                    );
                    let port = u16::from_be_bytes([first_plain[5], first_plain[6]]);
                    (ip.to_string(), port, 7)
                }
                0x03 => {
                    let dlen = first_plain[1] as usize;
                    let dom = String::from_utf8_lossy(&first_plain[2..2 + dlen]).into_owned();
                    let port = u16::from_be_bytes([first_plain[2 + dlen], first_plain[3 + dlen]]);
                    (dom, port, 4 + dlen)
                }
                _ => return,
            };

            let Ok(upstream) = tokio::net::TcpStream::connect((host.as_str(), port)).await else {
                return;
            };
            hits.fetch_add(1, Ordering::SeqCst);

            let (mut up_r, mut up_w) = upstream.into_split();
            if first_plain.len() > header_len
                && up_w.write_all(&first_plain[header_len..]).await.is_err()
            {
                return;
            }

            let c2u = async move {
                loop {
                    let mut el = [0u8; 18];
                    if ss_r.read_exact(&mut el).await.is_err() {
                        break;
                    }
                    let Ok(lb) = dec_cipher.decrypt(
                        &Nonce::from(inc_nonce(&mut dec_nonce)),
                        Payload { msg: &el, aad: &[] },
                    ) else {
                        break;
                    };
                    let plen = u16::from_be_bytes([lb[0], lb[1]]) as usize;
                    let mut ep = vec![0u8; plen + 16];
                    if ss_r.read_exact(&mut ep).await.is_err() {
                        break;
                    }
                    let Ok(pl) = dec_cipher.decrypt(
                        &Nonce::from(inc_nonce(&mut dec_nonce)),
                        Payload { msg: &ep, aad: &[] },
                    ) else {
                        break;
                    };
                    if up_w.write_all(&pl).await.is_err() {
                        break;
                    }
                }
                let _ = up_w.shutdown().await;
            };

            let u2c = async move {
                let mut srv_salt = [0u8; 32];
                rand::rng().fill_bytes(&mut srv_salt);
                if ss_w.write_all(&srv_salt).await.is_err() {
                    return;
                }
                let enc_cipher =
                    Aes256Gcm::new_from_slice(&derive_subkey(&master_key, &srv_salt)).unwrap();
                let mut enc_nonce = [0u8; 12];
                let mut buf = vec![0u8; 8192];
                loop {
                    let Ok(n) = up_r.read(&mut buf).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let lbe = (n as u16).to_be_bytes();
                    let el = enc_cipher
                        .encrypt(
                            &Nonce::from(inc_nonce(&mut enc_nonce)),
                            Payload {
                                msg: &lbe,
                                aad: &[],
                            },
                        )
                        .unwrap();
                    let ep = enc_cipher
                        .encrypt(
                            &Nonce::from(inc_nonce(&mut enc_nonce)),
                            Payload {
                                msg: &buf[..n],
                                aad: &[],
                            },
                        )
                        .unwrap();
                    if ss_w.write_all(&el).await.is_err() || ss_w.write_all(&ep).await.is_err() {
                        break;
                    }
                }
                let _ = ss_w.shutdown().await;
            };

            let _ = tokio::join!(c2u, u2c);
        });
    }
}

#[tokio::test]
async fn phase3_shadowsocks_aead_subscription_and_proxy_verification() {
    use axum::extract::Query;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use std::collections::HashMap;

    let data_dir = TempDir::new().unwrap();

    // 1. Start real Shadowsocks AEAD server (`aes-256-gcm`)
    let ss_hits = Arc::new(AtomicUsize::new(0));
    let ss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ss_port = ss_listener.local_addr().unwrap().port();
    let ss_hits_c = ss_hits.clone();
    let ss_task = tokio::spawn(async move {
        run_local_ss_aead_server(ss_listener, "ss-test-secret-pw".to_string(), ss_hits_c).await;
    });

    // 2. Start local HTTP proxy that requires auth (to test 407 failure detection too!)
    let auth_proxy_hits = Arc::new(AtomicUsize::new(0));
    let auth_proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_proxy_port = auth_proxy_listener.local_addr().unwrap().port();
    let auth_proxy_task = tokio::spawn(async move {
        run_local_http_proxy(
            auth_proxy_listener,
            "valid:pass".to_string(),
            auth_proxy_hits,
        )
        .await;
    });

    // 3. Start upstream HTTP server hosting:
    //    - Base64 Shadowsocks subscription at /sub
    //    - Paginated Gemini /v1beta/models
    //    - /generate_204 (204) and /not_found (404)
    let ss_ui = URL_SAFE_NO_PAD.encode("aes-256-gcm:ss-test-secret-pw");
    let ss_node_uri = format!("ss://{ss_ui}@127.0.0.1:{ss_port}#Test-SS-AEAD");
    let dummy_ui = URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:otherpw");
    let sub_body_b64 = B64.encode(
        format!("{ss_node_uri}\nvmess://skip-me\nss://{dummy_ui}@127.0.0.1:19999#Backup-Node\n")
            .as_bytes(),
    );

    let sub_body_clone = sub_body_b64.clone();
    let up_router = Router::new()
        .route(
            "/sub",
            get(move || {
                let body = sub_body_clone.clone();
                async move { (StatusCode::OK, body) }
            }),
        )
        .route("/generate_204", get(|| async { StatusCode::NO_CONTENT }))
        .route(
            "/not_found",
            get(|| async { (StatusCode::NOT_FOUND, "not found") }),
        )
        .route(
            "/v1beta/models",
            get(
                |headers: HeaderMap, Query(q): Query<HashMap<String, String>>| async move {
                    let key = headers
                        .get("x-goog-api-key")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if key != "ss-gemini-key" {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({ "error": "bad key" })),
                        )
                            .into_response();
                    }
                    if q.get("pageToken").map(String::as_str) == Some("page2") {
                        (
                        StatusCode::OK,
                        Json(json!({
                            "models": [
                                {
                                    "name": "models/gemini-3-flash-preview",
                                    "displayName": "Gemini 3 Flash Preview",
                                    "inputTokenLimit": 1048576,
                                    "supportedGenerationMethods": ["generateContent", "countTokens"]
                                }
                            ]
                        })),
                    )
                        .into_response()
                    } else {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "models": [
                                    {
                                        "name": "models/embedding-001",
                                        "displayName": "Embedding 001",
                                        "supportedGenerationMethods": ["embedContent"]
                                    },
                                    {
                                        "name": "models/gemini-2.5-flash",
                                        "displayName": "Gemini 2.5 Flash",
                                        "inputTokenLimit": 1048576,
                                        "supportedGenerationMethods": ["generateContent"]
                                    }
                                ],
                                "nextPageToken": "page2"
                            })),
                        )
                            .into_response()
                    }
                },
            ),
        )
        .route(
            "/v1beta/models/gemini-3-flash-preview",
            get(|headers: HeaderMap| async move {
                let key = headers
                    .get("x-goog-api-key")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if key == "ss-gemini-key" {
                    (
                        StatusCode::OK,
                        Json(json!({ "name": "models/gemini-3-flash-preview" })),
                    )
                        .into_response()
                } else {
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "error": "bad key" })),
                    )
                        .into_response()
                }
            }),
        );

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    let up_task = tokio::spawn(async move {
        let _ = axum::serve(up_listener, up_router).await;
    });

    // 4. Boot AegisSSH app
    let config = Config {
        bind_addr: "127.0.0.1:0".to_string(),
        data_dir: data_dir.path().to_path_buf(),
        vault_idle_timeout_secs: 600,
        session_ttl_secs: 3600,
        secure_cookie: false,
        monitor_bg_interval_secs: 20,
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
        Some(json!({ "username":"admin","password":"TEST-only-login-292","master_password": "ss-master-password!" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = set_cookie.unwrap().split(';').next().unwrap().to_string();

    // 5. Fetch & decode Shadowsocks subscription from HTTP URL
    let (st, _, sub_res) = json_req(
        &app,
        "POST",
        "/api/v1/ai/proxy/subscription",
        Some(&cookie),
        Some(json!({
            "input": format!("http://127.0.0.1:{up_port}/sub"),
            "fetch_proxy_mode": "direct"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "subscription parse failed: {sub_res}");
    assert_eq!(sub_res["format"], "base64-ss-sub");
    assert_eq!(sub_res["skipped_non_ss"], 1);
    let nodes = sub_res["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0]["name"], "Test-SS-AEAD");
    assert_eq!(nodes[0]["supported"], true);
    let imported_ss_uri = nodes[0]["ss_uri"].as_str().unwrap().to_string();

    // 6. Verify ss:// proxy connectivity against 204 AND 404 (both reachable -> ok: true!)
    let (st, _, probe_204) = json_req(
        &app,
        "POST",
        "/api/v1/ai/proxy/test",
        Some(&cookie),
        Some(json!({
            "proxy_mode": "custom",
            "custom_proxy_url": imported_ss_uri,
            "target_url": format!("http://127.0.0.1:{up_port}/generate_204")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(probe_204["ok"], true, "ss probe 204 failed: {probe_204}");
    assert_eq!(probe_204["status_code"], 204);
    assert!(
        !probe_204["masked_proxy"]
            .as_str()
            .unwrap()
            .contains("ss-test-secret-pw")
    );

    let (st, _, probe_404) = json_req(
        &app,
        "POST",
        "/api/v1/ai/proxy/test",
        Some(&cookie),
        Some(json!({
            "proxy_mode": "custom",
            "custom_proxy_url": imported_ss_uri,
            "target_url": format!("http://127.0.0.1:{up_port}/not_found")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        probe_404["ok"], true,
        "ss probe 404 should prove connectivity: {probe_404}"
    );
    assert_eq!(probe_404["status_code"], 404);
    assert!(ss_hits.load(Ordering::SeqCst) >= 2);

    // 7. Verify HTTP proxy with wrong credentials gets HTTP 407 -> ok: false!
    let (st, _, probe_407) = json_req(
        &app,
        "POST",
        "/api/v1/ai/proxy/test",
        Some(&cookie),
        Some(json!({
            "proxy_mode": "custom",
            "custom_proxy_url": format!("http://wrong:creds@127.0.0.1:{auth_proxy_port}"),
            "target_url": format!("http://127.0.0.1:{up_port}/generate_204")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        probe_407["ok"], false,
        "407 must be marked failed: {probe_407}"
    );

    // 8. Discover Gemini models over Shadowsocks ss:// tunnel (including nextPageToken pagination!)
    let (st, _, disc) = json_req(
        &app,
        "POST",
        "/api/v1/ai/models/discover",
        Some(&cookie),
        Some(json!({
            "provider_type": "gemini",
            "base_url": format!("http://127.0.0.1:{up_port}"),
            "api_key": "ss-gemini-key",
            "proxy_mode": "custom",
            "custom_proxy_url": imported_ss_uri
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "gemini discover over ss:// failed: {disc}"
    );
    assert_eq!(disc["recommended"], "gemini-3-flash-preview");
    let models = disc["models"].as_array().unwrap();
    let ids: Vec<&str> = models.iter().filter_map(|m| m["id"].as_str()).collect();
    assert_eq!(ids, vec!["gemini-3-flash-preview", "gemini-2.5-flash"]);
    assert_eq!(models[0]["raw_name"], "models/gemini-3-flash-preview");

    // 9. Save provider with `models/` prefixed model & encrypted ss:// custom proxy -> verify test_provider & test_proxy(provider_id)
    let (st, _, saved_prov) = json_req(
        &app,
        "POST",
        "/api/v1/ai/providers",
        Some(&cookie),
        Some(json!({
            "name": "Gemini via SS",
            "provider_type": "gemini",
            "base_url": format!("http://127.0.0.1:{up_port}"),
            "model": "models/gemini-3-flash-preview",
            "api_key": "ss-gemini-key",
            "proxy_mode": "custom",
            "custom_proxy_url": imported_ss_uri,
            "is_default": true
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "create ss provider failed: {saved_prov}"
    );
    assert!(!saved_prov.to_string().contains("ss-test-secret-pw"));
    let prov_id = saved_prov["id"].as_str().unwrap().to_string();

    let (st, _, prov_test) = json_req(
        &app,
        "POST",
        &format!("/api/v1/ai/providers/{prov_id}/test"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        prov_test["ok"], true,
        "provider test over ss:// failed: {prov_test}"
    );

    let (st, _, saved_proxy_test) = json_req(
        &app,
        "POST",
        "/api/v1/ai/proxy/test",
        Some(&cookie),
        Some(json!({
            "proxy_mode": "custom",
            "provider_id": prov_id,
            "target_url": format!("http://127.0.0.1:{up_port}/generate_204")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        saved_proxy_test["ok"], true,
        "saved custom ss proxy test failed: {saved_proxy_test}"
    );

    state.ss_tunnels.shutdown_all().await;
    ss_task.abort();
    auth_proxy_task.abort();
    up_task.abort();
}

/// Real in-process Shadowsocks-2022 (`2022-blake3-aes-256-gcm`) server with SIP022-EIH
/// (`iPSK:uPSK`) authentication, proving multi-user Shadowsocks-2022 compatibility with xray-core/sing-box.
async fn run_local_ss2022_eih_server(
    listener: TcpListener,
    ipsk: [u8; 32],
    upsk: [u8; 32],
    hit_counter: Arc<AtomicUsize>,
) {
    use aes::Aes256;
    use aes::cipher::BlockCipherDecrypt;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    use rand::Rng;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn inc_nonce(n: &mut [u8; 12]) -> [u8; 12] {
        let cur = *n;
        for b in n.iter_mut() {
            let (next, ov) = b.overflowing_add(1);
            *b = next;
            if !ov {
                break;
            }
        }
        cur
    }

    let expected_uhash = blake3::hash(&upsk);

    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let hits = hit_counter.clone();
        tokio::spawn(async move {
            let (mut ss_r, mut ss_w) = stream.into_split();

            // 1. Read 32-byte client salt + 16-byte SIP022 EIH block
            let mut client_salt = [0u8; 32];
            if ss_r.read_exact(&mut client_salt).await.is_err() {
                return;
            }
            let mut eih_block_bytes = [0u8; 16];
            if ss_r.read_exact(&mut eih_block_bytes).await.is_err() {
                return;
            }

            // 2. Verify EIH via AES-256-ECB decrypt with blake3_derive("shadowsocks 2022 identity subkey", iPSK || salt)
            let mut id_mat = Vec::with_capacity(64);
            id_mat.extend_from_slice(&ipsk);
            id_mat.extend_from_slice(&client_salt);
            let id_subkey = blake3::derive_key("shadowsocks 2022 identity subkey", &id_mat);
            let aes_ecb = Aes256::new_from_slice(&id_subkey).unwrap();
            let mut block = aes::Block::from(eih_block_bytes);
            aes_ecb.decrypt_block(&mut block);
            if block.as_slice() != &expected_uhash.as_bytes()[..16] {
                return; // EIH mismatch -> drop connection just like xray-core!
            }

            // 3. Derive session subkey from uPSK || client_salt
            let mut sess_mat = Vec::with_capacity(64);
            sess_mat.extend_from_slice(&upsk);
            sess_mat.extend_from_slice(&client_salt);
            let dec_subkey = blake3::derive_key("shadowsocks 2022 session subkey", &sess_mat);
            let dec = Aes256Gcm::new_from_slice(&dec_subkey).unwrap();
            let mut dec_nonce = [0u8; 12];

            // 4. Decrypt fixed header (11 + 16 = 27 bytes) & variable header
            let mut enc_fixed = [0u8; 27];
            if ss_r.read_exact(&mut enc_fixed).await.is_err() {
                return;
            }
            let Ok(fixed) = dec.decrypt(
                &Nonce::from(inc_nonce(&mut dec_nonce)),
                Payload {
                    msg: &enc_fixed,
                    aad: &[],
                },
            ) else {
                return;
            };
            if fixed[0] != 0 {
                return;
            }
            let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
            let mut enc_var = vec![0u8; var_len + 16];
            if ss_r.read_exact(&mut enc_var).await.is_err() {
                return;
            }
            let Ok(var) = dec.decrypt(
                &Nonce::from(inc_nonce(&mut dec_nonce)),
                Payload {
                    msg: &enc_var,
                    aad: &[],
                },
            ) else {
                return;
            };

            let (host, port, addr_len) = match var[0] {
                0x01 => (
                    std::net::Ipv4Addr::new(var[1], var[2], var[3], var[4]).to_string(),
                    u16::from_be_bytes([var[5], var[6]]),
                    7,
                ),
                0x03 => {
                    let dl = var[1] as usize;
                    (
                        String::from_utf8_lossy(&var[2..2 + dl]).into_owned(),
                        u16::from_be_bytes([var[2 + dl], var[3 + dl]]),
                        4 + dl,
                    )
                }
                _ => return,
            };
            let pad_len = u16::from_be_bytes([var[addr_len], var[addr_len + 1]]) as usize;
            let payload_start = addr_len + 2 + pad_len;

            let Ok(upstream) = tokio::net::TcpStream::connect((host.as_str(), port)).await else {
                return;
            };
            hits.fetch_add(1, Ordering::SeqCst);

            let (mut up_r, mut up_w) = upstream.into_split();
            if var.len() > payload_start && up_w.write_all(&var[payload_start..]).await.is_err() {
                return;
            }

            let c2u = async move {
                loop {
                    let mut el = [0u8; 18];
                    if ss_r.read_exact(&mut el).await.is_err() {
                        break;
                    }
                    let Ok(lb) = dec.decrypt(
                        &Nonce::from(inc_nonce(&mut dec_nonce)),
                        Payload { msg: &el, aad: &[] },
                    ) else {
                        break;
                    };
                    let plen = u16::from_be_bytes([lb[0], lb[1]]) as usize;
                    let mut ep = vec![0u8; plen + 16];
                    if ss_r.read_exact(&mut ep).await.is_err() {
                        break;
                    }
                    let Ok(pl) = dec.decrypt(
                        &Nonce::from(inc_nonce(&mut dec_nonce)),
                        Payload { msg: &ep, aad: &[] },
                    ) else {
                        break;
                    };
                    if up_w.write_all(&pl).await.is_err() {
                        break;
                    }
                }
                let _ = up_w.shutdown().await;
            };

            let u2c = async move {
                let mut buf = vec![0u8; 8192];
                let Ok(first_n) = up_r.read(&mut buf).await else {
                    return;
                };
                if first_n == 0 {
                    return;
                }
                let mut srv_salt = [0u8; 32];
                rand::rng().fill_bytes(&mut srv_salt);
                let mut rmat = Vec::with_capacity(64);
                rmat.extend_from_slice(&upsk);
                rmat.extend_from_slice(&srv_salt);
                let enc_subkey = blake3::derive_key("shadowsocks 2022 session subkey", &rmat);
                let enc = Aes256Gcm::new_from_slice(&enc_subkey).unwrap();
                let mut enc_nonce = [0u8; 12];

                // Fixed response header: type(1) + timestamp(8) + request_salt(32) + first_len(2)
                let now_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let mut resp_fixed = Vec::with_capacity(43);
                resp_fixed.push(1u8);
                resp_fixed.extend_from_slice(&now_secs.to_be_bytes());
                resp_fixed.extend_from_slice(&client_salt);
                resp_fixed.extend_from_slice(&(first_n as u16).to_be_bytes());

                let ef = enc
                    .encrypt(
                        &Nonce::from(inc_nonce(&mut enc_nonce)),
                        Payload {
                            msg: &resp_fixed,
                            aad: &[],
                        },
                    )
                    .unwrap();
                let ep = enc
                    .encrypt(
                        &Nonce::from(inc_nonce(&mut enc_nonce)),
                        Payload {
                            msg: &buf[..first_n],
                            aad: &[],
                        },
                    )
                    .unwrap();
                if ss_w.write_all(&srv_salt).await.is_err()
                    || ss_w.write_all(&ef).await.is_err()
                    || ss_w.write_all(&ep).await.is_err()
                {
                    return;
                }

                loop {
                    let Ok(n) = up_r.read(&mut buf).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let lbe = (n as u16).to_be_bytes();
                    let el = enc
                        .encrypt(
                            &Nonce::from(inc_nonce(&mut enc_nonce)),
                            Payload {
                                msg: &lbe,
                                aad: &[],
                            },
                        )
                        .unwrap();
                    let epl = enc
                        .encrypt(
                            &Nonce::from(inc_nonce(&mut enc_nonce)),
                            Payload {
                                msg: &buf[..n],
                                aad: &[],
                            },
                        )
                        .unwrap();
                    if ss_w.write_all(&el).await.is_err() || ss_w.write_all(&epl).await.is_err() {
                        break;
                    }
                }
                let _ = ss_w.shutdown().await;
            };

            let _ = tokio::join!(c2u, u2c);
        });
    }
}

#[tokio::test]
async fn phase3_shadowsocks_2022_eih_multi_user_tunnel() {
    let data_dir = TempDir::new().unwrap();
    let ipsk = [0x33u8; 32];
    let upsk = [0x77u8; 32];
    let ss_hits = Arc::new(AtomicUsize::new(0));

    let ss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ss_port = ss_listener.local_addr().unwrap().port();
    let ss_hits_c = ss_hits.clone();
    let ss_task = tokio::spawn(async move {
        run_local_ss2022_eih_server(ss_listener, ipsk, upsk, ss_hits_c).await;
    });

    let up_router = Router::new().route("/generate_204", get(|| async { StatusCode::NO_CONTENT }));
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    let up_task = tokio::spawn(async move {
        let _ = axum::serve(up_listener, up_router).await;
    });

    let config = Config {
        bind_addr: "127.0.0.1:0".to_string(),
        data_dir: data_dir.path().to_path_buf(),
        vault_idle_timeout_secs: 600,
        session_ttl_secs: 3600,
        secure_cookie: false,
        monitor_bg_interval_secs: 20,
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
        Some(json!({ "username":"admin","password":"TEST-only-login-292","master_password": "eih-master-password!" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = set_cookie.unwrap().split(';').next().unwrap().to_string();

    let ss_eih_uri = format!(
        "ss://2022-blake3-aes-256-gcm:{}:{}@127.0.0.1:{ss_port}#EIH-2022",
        B64.encode(ipsk),
        B64.encode(upsk),
    );
    let (st, _, res) = json_req(
        &app,
        "POST",
        "/api/v1/ai/proxy/test",
        Some(&cookie),
        Some(json!({
            "proxy_mode": "custom",
            "custom_proxy_url": ss_eih_uri,
            "target_url": format!("http://127.0.0.1:{up_port}/generate_204")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(res["ok"], true, "SS-2022 EIH proxy test failed: {res}");
    assert_eq!(res["status_code"], 204);
    assert_eq!(ss_hits.load(Ordering::SeqCst), 1);

    // Wrong uPSK must fail with explicit Shadowsocks diagnostic message!
    let wrong_uri = format!(
        "ss://2022-blake3-aes-256-gcm:{}:{}@127.0.0.1:{ss_port}#Bad-EIH",
        B64.encode(ipsk),
        B64.encode([0xAAu8; 32]),
    );
    let (st, _, bad_res) = json_req(
        &app,
        "POST",
        "/api/v1/ai/proxy/test",
        Some(&cookie),
        Some(json!({
            "proxy_mode": "custom",
            "custom_proxy_url": wrong_uri,
            "target_url": format!("http://127.0.0.1:{up_port}/generate_204")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bad_res["ok"], false);
    assert!(
        bad_res["message"]
            .as_str()
            .unwrap_or("")
            .contains("Shadowsocks"),
        "expected detailed Shadowsocks relay error, got: {bad_res}"
    );

    state.ss_tunnels.shutdown_all().await;
    ss_task.abort();
    up_task.abort();
}

#[tokio::test]
async fn phase3_openai_reasoning_effort_responses_and_none_fallback() {
    let data_dir = TempDir::new().unwrap();

    // Gateway A: Rejects `/v1/chat/completions` with exact `gpt-6.3-astra` reasoning_effort 400,
    // serves `/v1/responses` with SSE streaming text + function call!
    let resp_rounds = Arc::new(AtomicUsize::new(0));
    let resp_rounds_c = resp_rounds.clone();
    let gw_a = Router::new()
        .route(
            "/v1/chat/completions",
            post(|| async {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": {
                            "message": "Function tools with reasoning_effort are not supported for gpt-6.3-astra in /v1/chat/completions. To use function tools, use /v1/responses or set reasoning_effort to 'none'.",
                            "type": "invalid_request_error",
                            "param": "reasoning_effort",
                            "code": null
                        }
                    })),
                )
            }),
        )
        .route(
            "/v1/responses",
            post(move |Json(body): Json<Value>| {
                let rounds = resp_rounds_c.clone();
                async move {
                    assert_eq!(body["model"], "gpt-6.3-astra");
                    // Chat without a host exposes only the four usage readers.
                    let names=body["tools"].as_array().unwrap().iter().map(|v|v["name"].as_str().unwrap()).collect::<Vec<_>>();
                    assert_eq!(names,["get_context_breakdown","get_model_usage_summary","get_session_usage","get_task_usage"]);
                    let r = rounds.fetch_add(1, Ordering::SeqCst);
                    if r == 0 {
                        let sse = format!(
                            "data: {}\n\ndata: {}\n\ndata: {}\n\ndata: {}\n\n",
                            json!({
                                "type": "response.output_text.delta",
                                "delta": "Checking via Responses API. "
                            }),
                            json!({
                                "type": "response.output_item.added",
                                "output_index": 1,
                                "item": {
                                    "type": "function_call",
                                    "id": "fc_1",
                                    "call_id": "call_resp_1",
                                    "name": "get_host_metrics",
                                    "arguments": ""
                                }
                            }),
                            json!({
                                "type": "response.function_call_arguments.delta",
                                "output_index": 1,
                                "item_id": "fc_1",
                                "delta": "{}"
                            }),
                            json!({
                                "type": "response.output_item.done",
                                "output_index": 1,
                                "item": {
                                    "type": "function_call",
                                    "id": "fc_1",
                                    "call_id": "call_resp_1",
                                    "name": "get_host_metrics",
                                    "arguments": "{}"
                                }
                            })
                        );
                        ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
                    } else {
                        // Round 1 receives function_call_output in `input`!
                        assert!(body.to_string().contains("function_call_output"));
                        let sse = format!(
                            "data: {}\n\n",
                            json!({
                                "type": "response.output_text.delta",
                                "delta": "Responses API round 2 complete!"
                            })
                        );
                        ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
                    }
                }
            }),
        );
    let gw_a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_a_port = gw_a_listener.local_addr().unwrap().port();
    let gw_a_task = tokio::spawn(async move {
        let _ = axum::serve(gw_a_listener, gw_a).await;
    });

    // Gateway B: No `/v1/responses` (returns 404); accepts `/v1/chat/completions` when `reasoning_effort == "none"`!
    let gw_b = Router::new().route(
        "/v1/chat/completions",
        post(|Json(body): Json<Value>| async move {
            if body.get("reasoning_effort").and_then(Value::as_str) != Some("none") {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": {
                            "message": "Function tools with reasoning_effort are not supported for gpt-6.3-astra in /v1/chat/completions. To use function tools, use /v1/responses or set reasoning_effort to 'none'.",
                            "type": "invalid_request_error",
                            "param": "reasoning_effort"
                        }
                    })),
                )
                    .into_response();
            }
            let sse = format!(
                "data: {}\n\ndata: [DONE]\n\n",
                json!({
                    "choices": [{ "delta": { "content": "Fallback reasoning_effort=none succeeded!" } }]
                })
            );
            ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
        }),
    );
    let gw_b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_b_port = gw_b_listener.local_addr().unwrap().port();
    let gw_b_task = tokio::spawn(async move {
        let _ = axum::serve(gw_b_listener, gw_b).await;
    });

    let config = Config {
        bind_addr: "127.0.0.1:0".to_string(),
        data_dir: data_dir.path().to_path_buf(),
        vault_idle_timeout_secs: 600,
        session_ttl_secs: 3600,
        secure_cookie: false,
        monitor_bg_interval_secs: 20,
        monitor_ws_interval_secs: 2,
        monitor_retention_hours: 24,
    };
    let db = Database::open(&config.db_path()).unwrap();
    let state = AppState::new(config, db);
    let app = build_router(state);

    let (st, set_cookie, _) = json_req(
        &app,
        "POST",
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username":"admin","password":"TEST-only-login-292","master_password": "gpt6-master-password!" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = set_cookie.unwrap().split(';').next().unwrap().to_string();

    // Provider A (upgrades to /v1/responses)
    let (st, _, pa) = json_req(
        &app,
        "POST",
        "/api/v1/ai/providers",
        Some(&cookie),
        Some(json!({
            "name": "GPT-6.3 Responses",
            "provider_type": "openai",
            "base_url": format!("http://127.0.0.1:{gw_a_port}/v1"),
            "model": "gpt-6.3-astra",
            "api_key": "sk-test-gpt6",
            "proxy_mode": "direct",
            "is_default": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let pa_id = pa["id"].as_str().unwrap().to_string();

    let (st, evs_a) = sse_post_events(
        &app,
        "/api/v1/ai/chat",
        &cookie,
        Some(json!({
            "provider_id": pa_id,
            "messages": [{ "role": "user", "content": "Hello GPT-6.3" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let text_a: String = evs_a
        .iter()
        .filter(|e| e["type"] == "text")
        .filter_map(|e| e["delta"].as_str())
        .collect();
    assert!(
        text_a.contains("Checking via Responses API."),
        "got: {evs_a:?}"
    );
    assert!(
        text_a.contains("Responses API round 2 complete!"),
        "got: {evs_a:?}"
    );

    // Provider B (falls back to reasoning_effort="none" when /v1/responses is 404)
    let (st, _, pb) = json_req(
        &app,
        "POST",
        "/api/v1/ai/providers",
        Some(&cookie),
        Some(json!({
            "name": "GPT-6.3 Compat Gateway",
            "provider_type": "openai",
            "base_url": format!("http://127.0.0.1:{gw_b_port}/v1"),
            "model": "gpt-6.3-astra",
            "api_key": "sk-test-gpt6",
            "proxy_mode": "direct",
            "is_default": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let pb_id = pb["id"].as_str().unwrap().to_string();

    let (st, evs_b) = sse_post_events(
        &app,
        "/api/v1/ai/chat",
        &cookie,
        Some(json!({
            "provider_id": pb_id,
            "messages": [{ "role": "user", "content": "Hello compat gateway" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let text_b: String = evs_b
        .iter()
        .filter(|e| e["type"] == "text")
        .filter_map(|e| e["delta"].as_str())
        .collect();
    assert!(
        text_b.contains("Fallback reasoning_effort=none succeeded!"),
        "got: {evs_b:?}"
    );

    // Also verify /api/v1/monitor/fleet/history endpoint
    let (st, _, fh) = json_req(
        &app,
        "GET",
        "/api/v1/monitor/fleet/history?range=1h",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fh["range"], "1h");

    gw_a_task.abort();
    gw_b_task.abort();
}
