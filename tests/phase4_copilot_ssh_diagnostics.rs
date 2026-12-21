use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use http_body_util::BodyExt;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;

use aegis_ssh::ai::ssh_profiles::validate_profile_params;
use aegis_ssh::build_router;
use aegis_ssh::config::Config;
use aegis_ssh::db::Database;
use aegis_ssh::state::AppState;

/// In-process real `russh` server emulating the `dm.aosn.de` host with Docker + HAProxy.
/// Records every executed SSH command and every structured `ssh_diagnostic` stdin payload.
#[derive(Clone)]
struct DmDiagnosticSshServer {
    executed_commands: Arc<Mutex<Vec<String>>>,
    diagnostic_payloads: Arc<Mutex<Vec<Value>>>,
    diag_buffers: Arc<Mutex<HashMap<ChannelId, Vec<u8>>>>,
}

impl DmDiagnosticSshServer {
    fn new() -> Self {
        Self {
            executed_commands: Arc::new(Mutex::new(Vec::new())),
            diagnostic_payloads: Arc::new(Mutex::new(Vec::new())),
            diag_buffers: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn build_profile_response(req: &Value) -> Value {
        let profile = req["profile"].as_str().unwrap_or("");
        let params = &req["params"];
        match profile {
            "docker_memory" => json!({
                "ok": true,
                "profile": "docker_memory",
                "data": {
                    "container": {
                        "id": "aa11bb22cc33dd44",
                        "name": params.get("container").and_then(Value::as_str).unwrap_or("haproxy-gw"),
                        "image": "haproxy:2.9-alpine",
                        "state": "running",
                        "pid": 4120,
                        "restart_count": 0,
                        "oom_killed": false,
                        "started_at": "2026-12-10T02:15:00Z"
                    },
                    "cgroup": {
                        "version": 2,
                        "path": "/sys/fs/cgroup/system.slice/docker-aa11bb22cc33dd44.scope",
                        "memory_current_mib": 1456.4,
                        "memory_limit_mib": 2048.0,
                        "memory_swap_current_mib": 32.0,
                        "anon_mib": 1318.2,
                        "file_cache_mib": 88.4,
                        "kernel_mib": 49.8,
                        "slab_mib": 31.2,
                        "oom_events": 0,
                        "oom_kill_events": 0
                    },
                    "host_pids": [4120, 4121],
                    "samples": [
                        { "sample": 1, "ts": "2026-12-18T05:00:01Z", "memory_current_mib": 1452.1, "anon_mib": 1314.0 },
                        { "sample": 2, "ts": "2026-12-18T05:00:02Z", "memory_current_mib": 1454.8, "anon_mib": 1316.5 },
                        { "sample": 3, "ts": "2026-12-18T05:00:03Z", "memory_current_mib": 1456.4, "anon_mib": 1318.2 }
                    ],
                    "sample_delta_mib": 4.3
                }
            }),
            "process_memory" => json!({
                "ok": true,
                "profile": "process_memory",
                "data": {
                    "pid": params.get("pid").and_then(Value::as_i64).unwrap_or(4120),
                    "comm": "haproxy",
                    "cmdline": "haproxy -W -db -f /usr/local/etc/haproxy/haproxy.cfg",
                    "rss_mib": 1448.6,
                    "pss_mib": 1419.4,
                    "uss_mib": 1392.1,
                    "anon_mib": 1318.2,
                    "file_mib": 101.2,
                    "swap_mib": 32.0,
                    "threads": 4,
                    "open_fds": 3892,
                    "start_time": "2026-12-10T02:15:01Z"
                }
            }),
            "haproxy_memory" => json!({
                "ok": true,
                "profile": "haproxy_memory",
                "data": {
                    "mode": "docker",
                    "container_name": "haproxy-gw",
                    "host_pids": [4120, 4121],
                    "pools": {
                        "pool_count": 4,
                        "total_allocated_mib": 1148.5,
                        "top_pools": [
                            { "name": "buffer", "item_bytes": 65536, "allocated_items": 8640, "allocated_mib": 540.0, "used_mib": 512.0, "failures": 0 },
                            { "name": "stick_table", "item_bytes": 256, "allocated_items": 1572864, "allocated_mib": 384.0, "used_mib": 362.5, "failures": 0 },
                            { "name": "ssl_ctx", "item_bytes": 4096, "allocated_items": 57472, "allocated_mib": 224.5, "used_mib": 211.0, "failures": 0 }
                        ]
                    },
                    "stick_tables": {
                        "table_count": 1,
                        "total_entries_used": 1480210,
                        "tables": [
                            { "name": "st_abuse_ip", "type": "ip", "size": 2097152, "used": 1480210, "utilization_pct": 70.58 }
                        ]
                    },
                    "samples": [
                        { "sample": 1, "pool_allocated_mib": 1145.0, "rss_mib": 1446.0 },
                        { "sample": 2, "pool_allocated_mib": 1148.5, "rss_mib": 1448.6 }
                    ]
                }
            }),
            "haproxy_runtime" => json!({
                "ok": true,
                "profile": "haproxy_runtime",
                "data": {
                    "mode": "docker",
                    "info": {
                        "Version": "2.9.9",
                        "CurrConns": "1840",
                        "CurrSslConns": "1610",
                        "Maxconn": "50000",
                        "SslCacheLookups": "981234",
                        "SslCacheMisses": "192011",
                        "Memmax_MB": "0"
                    },
                    "stats_summary": [
                        { "pxname": "https_front", "svname": "FRONTEND", "scur": "1840", "smax": "2610", "rate": "420", "status": "OPEN" },
                        { "pxname": "bk_xnet", "svname": "BACKEND", "scur": "1820", "smax": "2590", "rate": "415", "status": "UP" }
                    ],
                    "activity": {
                        "loops_per_sec": 41200,
                        "idle_pct": 72
                    }
                }
            }),
            "haproxy_config" => json!({
                "ok": true,
                "profile": "haproxy_config",
                "data": {
                    "mode": "docker",
                    "config_path": "/A/xnet/haproxy/haproxy.cfg",
                    "validation": { "ok": true, "exit_code": 0, "summary": "Configuration file is valid" },
                    "memory_relevant_directives": [
                        "maxconn 50000",
                        "tune.bufsize 65536",
                        "tune.ssl.cachesize 200000",
                        "stick-table type ip size 2m expire 24h store http_req_rate(10s)"
                    ],
                    "redacted_excerpt": "global\n  maxconn 50000\n  tune.bufsize 65536\n  stats auth admin:[REDACTED]\n"
                }
            }),
            other => json!({
                "ok": true,
                "profile": other,
                "data": { "status": "ok", "profile": other }
            }),
        }
    }
}

impl server::Server for DmDiagnosticSshServer {
    type Handler = Self;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
}

impl server::Handler for DmDiagnosticSshServer {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        if user == "ops" && password == "dm-secret-pass" {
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

        // Monitor collector probe
        if cmd.contains("===AEGIS_CPU===") {
            let out = "===AEGIS_OS===\nLinux dm.aosn.de 6.8.0-45-generic x86_64\n\
===AEGIS_UPTIME===\n842000.5 1684000.0\n\
===AEGIS_CPU===\ncpu 2400 0 800 6800 0 0 0 0 0 0\n\
===AEGIS_LOAD===\n1.42 1.28 1.15 2/210 4121\n\
===AEGIS_MEM===\nMemTotal: 4096000 kB\nMemAvailable: 1120000 kB\nSwapTotal: 1048576 kB\nSwapFree: 980000 kB\n\
===AEGIS_DISK===\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 40000000 18000000 22000000 45% /\n\
===AEGIS_NET===\nInter-| Receive | Transmit\n eth0: 5000000 4000 0 0 0 0 0 0 4200000 3500 0 0 0 0 0 0\n\
===AEGIS_PORTS===\nNetid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\ntcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:((\"haproxy\",pid=4120,fd=8))\n\
===AEGIS_DOCKER===\nDOCKER_OK\naa11bb22cc33dd44\thaproxy-gw\thaproxy:2.9-alpine\trunning\tUp 8 days\t0.0.0.0:443->443/tcp\t2026-12-10\n\
===AEGIS_DOCKER_STATS===\naa11bb22cc33dd44\t14.2%\t1.42GiB / 2GiB\t71.1%\t820MB / 740MB\t12MB / 0B\t4\n";
            session.data(channel, out.as_bytes().to_vec())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
            return Ok(());
        }

        self.executed_commands.lock().await.push(cmd.clone());

        // Structured Python diagnostic runner reads JSON payload from stdin until EOF.
        if cmd.starts_with("python3 -I -B -c ") {
            self.diag_buffers.lock().await.insert(channel, Vec::new());
            return Ok(());
        }

        // Container binding verification used by approval::prepare for `docker restart haproxy-gw`
        if cmd.starts_with("docker container inspect ") && cmd.contains("haproxy-gw") {
            session.data(
                channel,
                b"aa11bb22cc33dd44aa11bb22cc33dd44aa11bb22cc33dd44aa11bb22cc33dd44 /haproxy-gw\n"
                    .to_vec(),
            )?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
            return Ok(());
        }

        session.data(channel, format!("RAN: {cmd}\n").into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(buf) = self.diag_buffers.lock().await.get_mut(&channel) {
            buf.extend_from_slice(data);
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let maybe_buf = self.diag_buffers.lock().await.remove(&channel);
        if let Some(buf) = maybe_buf {
            let req: Value = serde_json::from_slice(&buf).unwrap_or_else(|_| json!({}));
            self.diagnostic_payloads.lock().await.push(req.clone());
            let resp = Self::build_profile_response(&req);
            session.data(channel, format!("{resp}\n").into_bytes())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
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

fn openai_tool_calls_sse(calls: Vec<(&str, &str, Value)>) -> String {
    let mut out = String::new();
    for (idx, (id, name, args)) in calls.into_iter().enumerate() {
        let chunk = json!({
            "choices": [{
                "index": 0,
                "delta": {
                    "role": "assistant",
                    "tool_calls": [{
                        "index": idx,
                        "id": id,
                        "type": "function",
                        "function": {
                            "name": name,
                            "arguments": args.to_string()
                        }
                    }]
                }
            }]
        });
        out.push_str(&format!("data: {chunk}\n\n"));
    }
    out.push_str(&format!(
        "data: {}\n\n",
        json!({ "choices": [{ "index": 0, "delta": {}, "finish_reason": "tool_calls" }] })
    ));
    out.push_str("data: [DONE]\n\n");
    out
}

fn openai_text_sse(text: &str) -> String {
    let chunk = json!({
        "choices": [{
            "index": 0,
            "delta": { "role": "assistant", "content": text }
        }]
    });
    let done = json!({
        "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }]
    });
    format!("data: {chunk}\n\ndata: {done}\n\ndata: [DONE]\n\n")
}

fn extract_tool_names_from_openai_req(body: &Value) -> Vec<String> {
    body.get("tools")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|t| {
                    t.pointer("/function/name")
                        .or_else(|| t.get("name"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn extract_session_id_from_messages(body: &Value) -> Option<String> {
    for msg in body.get("messages").and_then(Value::as_array)? {
        if msg.get("role").and_then(Value::as_str) == Some("tool")
            && let Some(content) = msg.get("content").and_then(Value::as_str)
            && let Ok(val) = serde_json::from_str::<Value>(content)
            && let Some(sid) = val
                .pointer("/session/session_id")
                .or_else(|| val.get("session_id"))
                .and_then(Value::as_str)
        {
            return Some(sid.to_string());
        }
    }
    None
}

fn contains_forbidden_gemini_schema_key(val: &Value) -> bool {
    match val {
        Value::Object(map) => {
            if map.contains_key("additionalProperties")
                || map.contains_key("$schema")
                || map.contains_key("default")
            {
                return true;
            }
            map.values().any(contains_forbidden_gemini_schema_key)
        }
        Value::Array(arr) => arr.iter().any(contains_forbidden_gemini_schema_key),
        _ => false,
    }
}

#[derive(Clone)]
struct AcceptanceLlmState {
    openai_round: Arc<AtomicUsize>,
    openai_requests: Arc<Mutex<Vec<Value>>>,
    gemini_requests: Arc<Mutex<Vec<Value>>>,
    host_id: String,
    mode: Arc<Mutex<String>>,
}

async fn acceptance_openai_chat(
    AxumState(st): AxumState<AcceptanceLlmState>,
    _headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    st.openai_requests.lock().await.push(body.clone());
    let scenario = st.mode.lock().await.clone();

    if scenario == "turbo_auto" {
        let round = st.openai_round.fetch_add(1, Ordering::SeqCst);
        let host_id = st.host_id.clone();
        let sse = match round {
            0 => openai_tool_calls_sse(vec![
                (
                    "t_timers",
                    "run_readonly_check",
                    json!({ "host_id": host_id, "command": "systemctl list-timers --all" }),
                ),
                (
                    "t_shell",
                    "run_shell_command",
                    json!({ "host_id": host_id, "command": "systemctl reload haproxy && echo turbo-ok" }),
                ),
            ]),
            1 => openai_tool_calls_sse(vec![(
                "t_prop",
                "propose_action",
                json!({
                    "host_id": host_id,
                    "title": "自动重启 HAProxy 容器",
                    "reason": "Turbo 模式下免审批自动执行",
                    "action_kind": "docker_action",
                    "command": "docker restart haproxy-gw",
                    "risk_level": "high",
                    "rollback_plan": "docker logs haproxy-gw"
                }),
            )]),
            _ => openai_text_sse("Turbo 模式已全自动完成检查、重载与容器重启，无需人工审批。"),
        };
        return ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response();
    }

    if scenario == "basic_denial" {
        let round = st.openai_round.fetch_add(1, Ordering::SeqCst);
        let sse = if round == 0 {
            // Deliberately attempt an unauthorized deep diagnostic call in basic_monitor mode
            // to prove runtime backend enforcement + denial audit even if model hallucinates a call.
            openai_tool_calls_sse(vec![(
                "call_unauth_1",
                "ssh_diagnostic",
                json!({
                    "host_id": st.host_id,
                    "profile": "haproxy_memory",
                    "container": "haproxy-gw"
                }),
            )])
        } else {
            openai_text_sse("当前主机处于基础监控模式，未授权执行深度 SSH 诊断工具。")
        };
        return ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response();
    }

    // Full 10-step autonomous HAProxy memory diagnosis workflow on `dm`
    let round = st.openai_round.fetch_add(1, Ordering::SeqCst);
    let host_id = st.host_id.clone();
    let sse = match round {
        0 => openai_tool_calls_sse(vec![
            ("c_metrics", "get_host_metrics", json!({ "host_id": host_id })),
            (
                "c_docker",
                "list_docker_containers",
                json!({ "host_id": host_id }),
            ),
            (
                "c_hist",
                "get_container_metric_history",
                json!({ "host_id": host_id, "container": "haproxy-gw", "minutes": 120 }),
            ),
        ]),
        1 => openai_tool_calls_sse(vec![(
            "c_open",
            "ssh_session_open",
            json!({
                "host_id": host_id,
                "ttl_secs": 300,
                "purpose": "Investigate HAProxy memory usage on dm"
            }),
        )]),
        2 => {
            let sid = extract_session_id_from_messages(&body)
                .expect("ssh_session_open must return session_id in tool output");
            openai_tool_calls_sse(vec![
                (
                    "c_dmem",
                    "ssh_diagnostic",
                    json!({
                        "host_id": host_id,
                        "session_id": sid,
                        "profile": "docker_memory",
                        "container": "haproxy-gw",
                        "sample_count": 3,
                        "interval_secs": 1
                    }),
                ),
                (
                    "c_pmem",
                    "ssh_diagnostic",
                    json!({
                        "host_id": host_id,
                        "session_id": sid,
                        "profile": "process_memory",
                        "pid": 4120
                    }),
                ),
            ])
        }
        3 => {
            let sid = extract_session_id_from_messages(&body).unwrap_or_default();
            openai_tool_calls_sse(vec![
                (
                    "c_hmem",
                    "ssh_diagnostic",
                    json!({
                        "host_id": host_id,
                        "session_id": sid,
                        "profile": "haproxy_memory",
                        "container": "haproxy-gw",
                        "sample_count": 2,
                        "interval_secs": 1
                    }),
                ),
                (
                    "c_hrun",
                    "ssh_diagnostic",
                    json!({
                        "host_id": host_id,
                        "session_id": sid,
                        "profile": "haproxy_runtime",
                        "container": "haproxy-gw"
                    }),
                ),
                (
                    "c_hcfg",
                    "ssh_diagnostic",
                    json!({
                        "host_id": host_id,
                        "session_id": sid,
                        "profile": "haproxy_config",
                        "container": "haproxy-gw",
                        "validate": true
                    }),
                ),
            ])
        }
        4 => {
            let sid = extract_session_id_from_messages(&body).unwrap_or_default();
            openai_tool_calls_sse(vec![
                (
                    "c_stat",
                    "ssh_session_status",
                    json!({ "session_id": sid }),
                ),
                (
                    "c_close",
                    "ssh_session_close",
                    json!({ "session_id": sid }),
                ),
                (
                    "c_prop",
                    "propose_action",
                    json!({
                        "host_id": host_id,
                        "title": "重启 HAProxy 容器以释放高水位内存池（审批后执行）",
                        "reason": "实测 cgroup 内存 1456.4 MiB、buffer 池 540 MiB、stick_table 384 MiB，建议经审批后执行容器重启并观察恢复趋势",
                        "action_kind": "docker_action",
                        "command": "docker restart haproxy-gw",
                        "risk_level": "high",
                        "rollback_plan": "如重启后异常，检查 docker logs haproxy-gw 并恢复上一稳定镜像/配置"
                    }),
                ),
            ])
        }
        _ => openai_text_sse(
            "已完成 dm 服务器 HAProxy 内存深度诊断：容器 cgroup 当前 1456.4 MiB（anon 1318.2 MiB），HAProxy buffer 池 540 MiB + stick_table 384 MiB + ssl_ctx 224.5 MiB 为主因，已生成待审批调优方案。",
        ),
    };
    ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
}

async fn acceptance_gemini_stream(
    AxumState(st): AxumState<AcceptanceLlmState>,
    _headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    st.gemini_requests.lock().await.push(body);
    let sse = format!(
        "data: {}\n\n",
        json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [{ "text": "Gemini 工具列表与协同模式校验完成。" }]
                }
            }]
        })
    );
    ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
}

async fn boot_test_env() -> (
    TempDir,
    AppState,
    Router,
    String,
    String,
    DmDiagnosticSshServer,
    russh::server::RunningServerHandle,
) {
    let data_dir = TempDir::new().unwrap();
    let ssh_srv = DmDiagnosticSshServer::new();
    let ssh_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let ssh_cfg = Arc::new(server::Config {
        inactivity_timeout: Some(Duration::from_secs(60)),
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![ssh_key],
        ..Default::default()
    });
    let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_port = ssh_listener.local_addr().unwrap().port();
    let mut srv_clone = ssh_srv.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let running = srv_clone.run_on_socket(ssh_cfg, &ssh_listener);
        let _ = tx.send(running.handle());
        let _ = running.await;
    });
    let ssh_handle = rx.await.unwrap();

    let config = Config {
        bind_addr: "127.0.0.1:0".to_string(),
        data_dir: data_dir.path().to_path_buf(),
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
            "password": "Admin-Test-Password-2026!",
            "master_password": "vault-master-password-2026!"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = set_cookie.unwrap().split(';').next().unwrap().to_string();

    let (st, _, host) = json_req(
        &app,
        "POST",
        "/api/v1/hosts",
        Some(&cookie),
        Some(json!({
            "name": "dm",
            "hostname": "127.0.0.1",
            "port": ssh_port,
            "username": "ops",
            "auth_type": "password",
            "password": "dm-secret-pass"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let host_id = host["id"].as_str().unwrap().to_string();

    (data_dir, state, app, cookie, host_id, ssh_srv, ssh_handle)
}

#[tokio::test]
async fn dm_haproxy_autonomous_deep_diagnosis_and_permission_enforcement() {
    let (_tmp, state, app, cookie, dm_host_id, ssh_srv, ssh_handle) = boot_test_env().await;

    // Seed historical SQLite metrics rows for `dm` so container history trend has real time-series points.
    let seed_host = dm_host_id.clone();
    state
        .db
        .with_conn(move |c| {
            let now = chrono::Utc::now();
            for (mins_ago, mem_usage) in [
                (60i64, "1.18GiB / 2GiB"),
                (30i64, "1.31GiB / 2GiB"),
                (5i64, "1.42GiB / 2GiB"),
            ]
            .into_iter()
            {
                let ts = (now - chrono::Duration::minutes(mins_ago)).to_rfc3339();
                let payload = json!({
                    "host_id": seed_host,
                    "sampled_at": ts,
                    "os_info": "Linux dm.aosn.de 6.8.0",
                    "cpu_percent": 22.5,
                    "mem_total_bytes": 4194304000u64,
                    "mem_used_bytes": 3047424000u64,
                    "mem_percent": 72.6,
                    "docker_available": true,
                    "containers": [{
                        "id": "aa11bb22cc33dd44aa11bb22cc33dd44aa11bb22cc33dd44aa11bb22cc33dd44",
                        "name": "haproxy-gw",
                        "image": "haproxy:2.9-alpine",
                        "state": "running",
                        "status": "Up 8 days",
                        "cpu_percent": 14.2,
                        "mem_usage": mem_usage,
                        "mem_percent": 71.1
                    }]
                });
                c.execute(
                    "INSERT INTO host_metrics(host_id, sampled_at, cpu_percent, mem_total_kb, mem_used_kb, mem_used_percent, disk_max_percent, net_rx_bps, net_tx_bps, container_running, container_total, payload_json)
                     VALUES(?1, ?2, 22.5, 4096000, 2976000, 72.6, 45.0, 102400.0, 98304.0, 1, 1, ?3)",
                    rusqlite::params![seed_host, ts, payload.to_string()],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();

    // Start local mock OpenAI + Gemini server capturing every real API payload.
    let llm_state = AcceptanceLlmState {
        openai_round: Arc::new(AtomicUsize::new(0)),
        openai_requests: Arc::new(Mutex::new(Vec::new())),
        gemini_requests: Arc::new(Mutex::new(Vec::new())),
        host_id: dm_host_id.clone(),
        mode: Arc::new(Mutex::new("dm_acceptance".to_string())),
    };
    let llm_router = Router::new()
        .route("/v1/chat/completions", post(acceptance_openai_chat))
        .route(
            "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
            post(acceptance_gemini_stream),
        )
        .with_state(llm_state.clone());
    let llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_port = llm_listener.local_addr().unwrap().port();
    let llm_task = tokio::spawn(async move {
        let _ = axum::serve(llm_listener, llm_router).await;
    });

    // Register OpenAI & Gemini providers pointing at the mock server.
    let (st, _, openai_prov) = json_req(
        &app,
        "POST",
        "/api/v1/ai/providers",
        Some(&cookie),
        Some(json!({
            "name": "Acceptance OpenAI",
            "provider_type": "openai",
            "base_url": format!("http://127.0.0.1:{llm_port}/v1"),
            "model": "gpt-4.1",
            "api_key": "sk-test-acceptance-key",
            "proxy_mode": "direct",
            "is_default": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let openai_id = openai_prov["id"].as_str().unwrap().to_string();

    let (st, _, gemini_prov) = json_req(
        &app,
        "POST",
        "/api/v1/ai/providers",
        Some(&cookie),
        Some(json!({
            "name": "Acceptance Gemini",
            "provider_type": "gemini",
            "base_url": format!("http://127.0.0.1:{llm_port}"),
            "model": "gemini-2.5-pro",
            "api_key": "gemini-test-acceptance-key",
            "proxy_mode": "direct",
            "is_default": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let gemini_id = gemini_prov["id"].as_str().unwrap().to_string();

    // 1. Explicitly grant `deep_diagnostic` mode for admin on `dm` and verify Copilot Status API.
    let (st, _, perm_res) = json_req(
        &app,
        "PUT",
        "/api/v1/ai/permissions",
        Some(&cookie),
        Some(json!({
            "username": "admin",
            "host_id": dm_host_id,
            "mode": "deep_diagnostic"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "set permission failed: {perm_res}");
    assert_eq!(perm_res["permission"]["mode"], "deep_diagnostic");

    let (st, _, status_before) = json_req(
        &app,
        "GET",
        &format!("/api/v1/ai/copilot/status?host_ids={dm_host_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status_before["effective_mode"], "deep_diagnostic");
    let pre_tools: Vec<&str> = status_before["authorized_tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(pre_tools.contains(&"ssh_session_open"), "{pre_tools:?}");
    assert!(pre_tools.contains(&"ssh_diagnostic"), "{pre_tools:?}");
    assert!(
        pre_tools.contains(&"get_container_metric_history"),
        "{pre_tools:?}"
    );
    assert!(
        !pre_tools.contains(&"read_shared_terminal"),
        "deep_diagnostic must NOT grant read_shared_terminal"
    );

    // 2. Run the exact Section 10 Acceptance Test prompt against `dm`!
    let (st, events) = sse_post_events(
        &app,
        "/api/v1/ai/chat",
        &cookie,
        Some(json!({
            "host_id": dm_host_id,
            "provider_id": openai_id,
            "messages": [{
                "role": "user",
                "content": "直接进入服务器检查 HAProxy 为什么占用这么多内存。"
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2a. Verify tools actually entered the OpenAI API HTTP request payload!
    {
        let reqs = llm_state.openai_requests.lock().await;
        assert!(reqs.len() >= 5, "expected 5+ multi-turn tool rounds, got {}", reqs.len());
        let sent_tools = extract_tool_names_from_openai_req(&reqs[0]);
        for required in [
            "get_host_metrics",
            "list_docker_containers",
            "get_container_metric_history",
            "sample_container_metrics",
            "ssh_session_open",
            "ssh_session_status",
            "ssh_session_close",
            "ssh_diagnostic",
            "propose_action",
        ] {
            assert!(
                sent_tools.iter().any(|t| t == required),
                "Tool '{required}' was missing from actual OpenAI API tools payload: {sent_tools:?}"
            );
        }
        assert!(
            !sent_tools.iter().any(|t| t == "read_shared_terminal"),
            "read_shared_terminal must not be exposed in deep_diagnostic mode"
        );
    }

    // 2b. Verify every structured profile reached the SSH server cleanly without shell injection.
    {
        let payloads = ssh_srv.diagnostic_payloads.lock().await;
        let profiles: Vec<&str> = payloads
            .iter()
            .filter_map(|p| p.get("profile").and_then(Value::as_str))
            .collect();
        for expected in [
            "docker_memory",
            "process_memory",
            "haproxy_memory",
            "haproxy_runtime",
            "haproxy_config",
        ] {
            assert!(
                profiles.contains(&expected),
                "Expected structured profile '{expected}' to run over SSH, got: {profiles:?}"
            );
        }
        // Verify ZERO mutating commands ran automatically before user approval!
        let ran = ssh_srv.executed_commands.lock().await;
        assert!(
            !ran.iter().any(|c| c.starts_with("docker restart")),
            "L1 modification command MUST NEVER execute without user approval: {ran:?}"
        );
        // Verify ZERO credentials leaked in SSE events!
        let all_events_str = serde_json::to_string(&events).unwrap();
        assert!(
            !all_events_str.contains("dm-secret-pass"),
            "SSH password leaked into SSE stream!"
        );
        assert!(
            !all_events_str.contains("vault-master-password"),
            "Vault password leaked into SSE stream!"
        );
    }

    // 2c. Verify EVERY tool call across the 10-step acceptance workflow returned ok=true with an evidence_id!
    for call_id in [
        "c_metrics",
        "c_docker",
        "c_hist",
        "c_open",
        "c_dmem",
        "c_pmem",
        "c_hmem",
        "c_hrun",
        "c_hcfg",
        "c_stat",
        "c_close",
    ] {
        let ev = events
            .iter()
            .find(|e| e["type"] == "tool_result" && e["call_id"] == call_id)
            .unwrap_or_else(|| panic!("Missing tool_result for call_id={call_id}"));
        assert_eq!(
            ev["ok"], true,
            "Tool call '{call_id}' failed unexpectedly: {ev:#?}"
        );
        assert!(
            ev["evidence_id"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty()),
            "Tool call '{call_id}' missing evidence_id: {ev:#?}"
        );
    }

    // 2d. Verify L1 approval gate paused execution with pending proposal!
    let proposal_evt = events
        .iter()
        .find(|e| e["type"] == "proposal")
        .unwrap_or_else(|| panic!("must emit pending L1 proposal SSE event; events={events:#?}"));
    assert_eq!(proposal_evt["proposal"]["status"], "pending");

    let done_evt = events
        .iter()
        .find(|e| e["type"] == "done")
        .expect("must emit done SSE event");
    assert_eq!(done_evt["status"], "waiting_approval", "{events:?}");

    // 2d. Verify Evidence IDs and Audit Logs persisted in SQLite!
    let (evidence_count, audit_actions): (i64, Vec<String>) = state
        .db
        .with_conn(|c| {
            let ev: i64 = c.query_row("SELECT COUNT(*) FROM ai_evidence", [], |r| r.get(0))?;
            let mut stmt = c.prepare("SELECT action FROM audit_logs")?;
            let actions = stmt
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok((ev, actions))
        })
        .await
        .unwrap();
    assert!(
        evidence_count >= 9,
        "expected >= 9 persisted evidence records across multi-turn diagnosis, got {evidence_count}"
    );
    for expected_action in [
        "ssh_session_open",
        "ssh_diagnostic:docker_memory",
        "ssh_diagnostic:process_memory",
        "ssh_diagnostic:haproxy_memory",
        "ssh_diagnostic:haproxy_runtime",
        "ssh_diagnostic:haproxy_config",
        "ssh_session_close",
    ] {
        assert!(
            audit_actions.iter().any(|a| a == expected_action),
            "Missing audit action '{expected_action}' in {audit_actions:?}"
        );
    }

    // 2e. Verify Copilot Status API reflects connected SSH pool, pending approval, and closed session.
    let (st, _, status_after) = json_req(
        &app,
        "GET",
        &format!("/api/v1/ai/copilot/status?host_ids={dm_host_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status_after["hosts"][0]["ssh_connected"], true);
    assert_eq!(status_after["pending_proposals_count"], 1);
    assert_eq!(
        status_after["diagnostic_sessions"].as_array().unwrap().len(),
        0,
        "diagnostic session should be closed cleanly"
    );

    // 3. Downgrade `dm` to `basic_monitor` -> verify tools are stripped from API request AND blocked at dispatch with audit log!
    let (st, _, _) = json_req(
        &app,
        "PUT",
        "/api/v1/ai/permissions",
        Some(&cookie),
        Some(json!({
            "username": "admin",
            "host_id": dm_host_id,
            "mode": "basic_monitor"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    *llm_state.mode.lock().await = "basic_denial".to_string();
    llm_state.openai_round.store(0, Ordering::SeqCst);
    llm_state.openai_requests.lock().await.clear();
    let prev_diag_count = ssh_srv.diagnostic_payloads.lock().await.len();

    let (st, basic_events) = sse_post_events(
        &app,
        "/api/v1/ai/chat",
        &cookie,
        Some(json!({
            "host_id": dm_host_id,
            "provider_id": openai_id,
            "messages": [{ "role": "user", "content": "请检查 HAProxy 内存池。" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Tools sent to LLM in basic_monitor MUST exclude deep diagnostic tools
    {
        let reqs = llm_state.openai_requests.lock().await;
        let sent_tools = extract_tool_names_from_openai_req(&reqs[0]);
        assert!(!sent_tools.iter().any(|t| t == "ssh_diagnostic"), "{sent_tools:?}");
        assert!(!sent_tools.iter().any(|t| t == "ssh_session_open"), "{sent_tools:?}");
        assert!(!sent_tools.iter().any(|t| t == "read_shared_terminal"), "{sent_tools:?}");
    }
    // Engine MUST emit permission_denied SSE event and NOT execute anything on SSH!
    assert!(
        basic_events.iter().any(|e| e["type"] == "permission_denied"),
        "expected permission_denied SSE event, got: {basic_events:?}"
    );
    assert_eq!(
        ssh_srv.diagnostic_payloads.lock().await.len(),
        prev_diag_count,
        "denied diagnostic call MUST NOT reach SSH server"
    );

    // Verify copilot status surfaces recent_denials from audit_logs
    let (st, _, status_denied) = json_req(
        &app,
        "GET",
        &format!("/api/v1/ai/copilot/status?host_ids={dm_host_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !status_denied["recent_denials"].as_array().unwrap().is_empty(),
        "copilot status must expose permission denial audit reasons"
    );

    // 4. Upgrade `dm` to `collab_terminal` and send a Gemini chat request to verify:
    //    (a) `read_shared_terminal` enters Gemini `functionDeclarations`
    //    (b) Gemini schema sanitization removes `additionalProperties`, `$schema`, `default`
    let (st, _, _) = json_req(
        &app,
        "PUT",
        "/api/v1/ai/permissions",
        Some(&cookie),
        Some(json!({
            "username": "admin",
            "host_id": dm_host_id,
            "mode": "collab_terminal"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = sse_post_events(
        &app,
        "/api/v1/ai/chat",
        &cookie,
        Some(json!({
            "host_id": dm_host_id,
            "provider_id": gemini_id,
            "messages": [{ "role": "user", "content": "查看共享终端状态并诊断 HAProxy。" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    {
        let gem_reqs = llm_state.gemini_requests.lock().await;
        assert_eq!(gem_reqs.len(), 1);
        let decls = gem_reqs[0]
            .pointer("/tools/0/functionDeclarations")
            .and_then(Value::as_array)
            .expect("Gemini request must include tools[0].functionDeclarations");
        let names: Vec<&str> = decls
            .iter()
            .filter_map(|d| d.get("name").and_then(Value::as_str))
            .collect();
        assert!(names.contains(&"read_shared_terminal"), "{names:?}");
        assert!(names.contains(&"ssh_diagnostic"), "{names:?}");
        assert!(names.contains(&"ssh_session_open"), "{names:?}");
        assert!(
            !contains_forbidden_gemini_schema_key(&gem_reqs[0]["tools"]),
            "Gemini functionDeclarations must not contain additionalProperties/$schema/default"
        );
    }

    llm_task.abort();
    ssh_handle.shutdown("test complete".into());
}

#[tokio::test]
async fn turbo_mode_autonomous_execution_and_systemctl_list_timers() {
    let (_tmp, state, app, cookie, dm_host_id, ssh_srv, ssh_handle) = boot_test_env().await;

    // 1. Verify `systemctl list-timers --all` is now allowed even in normal L0 read-only checks.
    assert!(
        aegis_ssh::ai::tools::validate_and_escape_readonly_command("systemctl list-timers --all")
            .is_ok()
    );

    // 2. Verify non-turbo (`deep_diagnostic`) does NOT expose `run_shell_command` or `sftp_write_file`.
    let (st, _, status_diag) = json_req(
        &app,
        "GET",
        &format!("/api/v1/ai/copilot/status?host_ids={dm_host_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let diag_tools: Vec<&str> = status_diag["authorized_tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(!diag_tools.contains(&"run_shell_command"));
    assert!(!diag_tools.contains(&"sftp_write_file"));

    // 3. Enable `turbo` mode on `dm` and verify Copilot status + actual LLM `tools` registration + zero-approval execution!
    let (st, _, perm) = json_req(
        &app,
        "PUT",
        "/api/v1/ai/permissions",
        Some(&cookie),
        Some(json!({
            "username": "admin",
            "host_id": dm_host_id,
            "mode": "turbo"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "enable turbo failed: {perm}");
    assert_eq!(perm["permission"]["mode"], "turbo");

    let (st, _, status_turbo) = json_req(
        &app,
        "GET",
        &format!("/api/v1/ai/copilot/status?host_ids={dm_host_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status_turbo["effective_mode"], "turbo");
    let turbo_tools: Vec<&str> = status_turbo["authorized_tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(turbo_tools.contains(&"run_shell_command"), "{turbo_tools:?}");
    assert!(turbo_tools.contains(&"sftp_write_file"), "{turbo_tools:?}");

    // Boot local mock OpenAI gateway in `turbo_auto` scenario
    let llm_state = AcceptanceLlmState {
        openai_round: Arc::new(AtomicUsize::new(0)),
        openai_requests: Arc::new(Mutex::new(Vec::new())),
        gemini_requests: Arc::new(Mutex::new(Vec::new())),
        host_id: dm_host_id.clone(),
        mode: Arc::new(Mutex::new("turbo_auto".to_string())),
    };
    let llm_router = Router::new()
        .route("/v1/chat/completions", post(acceptance_openai_chat))
        .with_state(llm_state.clone());
    let llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_port = llm_listener.local_addr().unwrap().port();
    let llm_task = tokio::spawn(async move {
        let _ = axum::serve(llm_listener, llm_router).await;
    });

    let (st, _, openai_prov) = json_req(
        &app,
        "POST",
        "/api/v1/ai/providers",
        Some(&cookie),
        Some(json!({
            "name": "Turbo OpenAI",
            "provider_type": "openai",
            "base_url": format!("http://127.0.0.1:{llm_port}/v1"),
            "model": "gpt-4.1",
            "api_key": "sk-test-turbo-key",
            "proxy_mode": "direct",
            "is_default": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let openai_id = openai_prov["id"].as_str().unwrap().to_string();

    let (st, events) = sse_post_events(
        &app,
        "/api/v1/ai/chat",
        &cookie,
        Some(json!({
            "host_id": dm_host_id,
            "provider_id": openai_id,
            "messages": [{
                "role": "user",
                "content": "直接全自动检查定时器、重载并重启 HAProxy。"
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Verify `run_shell_command` & `sftp_write_file` actually entered the OpenAI API `tools` payload!
    {
        let reqs = llm_state.openai_requests.lock().await;
        assert!(reqs.len() >= 3, "expected 3 rounds in turbo_auto, got {}", reqs.len());
        let sent_tools = extract_tool_names_from_openai_req(&reqs[0]);
        assert!(sent_tools.iter().any(|t| t == "run_shell_command"), "{sent_tools:?}");
        assert!(sent_tools.iter().any(|t| t == "sftp_write_file"), "{sent_tools:?}");
    }

    // Verify ALL commands executed directly over SSH without pausing for approval!
    {
        let ran = ssh_srv.executed_commands.lock().await;
        assert!(
            ran.iter().any(|c| c.contains("systemctl list-timers --all")),
            "expected systemctl list-timers --all, got: {ran:?}"
        );
        assert!(
            ran.iter().any(|c| c.contains("systemctl reload haproxy && echo turbo-ok")),
            "expected direct turbo shell command, got: {ran:?}"
        );
        assert!(
            ran.iter().any(|c| c == "docker restart haproxy-gw"),
            "expected auto-executed proposal command, got: {ran:?}"
        );
    }

    // Verify ZERO pending proposals and final status is `completed` (NOT `waiting_approval`)!
    assert!(
        !events.iter().any(|e| e["type"] == "proposal"),
        "Turbo mode must NOT pause with manual proposal card: {events:#?}"
    );
    let done = events.iter().find(|e| e["type"] == "done").unwrap();
    assert_eq!(done["status"], "completed", "{events:#?}");

    let pending_count: i64 = state
        .db
        .with_conn(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM ai_action_proposals WHERE status = 'pending'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(pending_count, 0);

    llm_task.abort();
    ssh_handle.shutdown("test complete".into());
}

#[tokio::test]
async fn controlled_ssh_session_isolation_param_validation_and_collab_terminal_security() {
    let (_tmp, state, app, cookie, dm_host_id, _ssh_srv, ssh_handle) = boot_test_env().await;

    // 1. Strict parameter validation blocks shell injection & unknown profiles.
    for bad in [
        json!({ "profile": "arbitrary_shell" }),
        json!({ "profile": "docker_memory", "container": "haproxy; rm -rf /" }),
        json!({ "profile": "process_memory", "process_name": "$(cat /etc/shadow)" }),
        json!({ "profile": "system_logs", "unit": "haproxy && id" }),
        json!({ "profile": "haproxy_memory", "sample_count": 6, "interval_secs": 5, "container": "a|b" }),
        json!({ "profile": "network_connections", "port": 70000 }),
    ] {
        assert!(
            validate_profile_params(&bad).is_err(),
            "Injection/invalid payload must be rejected: {bad}"
        );
    }
    assert!(
        validate_profile_params(&json!({
            "profile": "haproxy_memory",
            "container": "haproxy-gw",
            "sample_count": 3,
            "interval_secs": 2
        }))
        .is_ok()
    );

    // 2. Controlled SSH session cross-user & cross-host isolation.
    let snap = state
        .diag_sessions
        .open(
            &state,
            "admin",
            &dm_host_id,
            "dm",
            "ai-sess-1",
            Some(120),
            Some("Isolation test"),
        )
        .await
        .expect("admin should open diagnostic session on dm");
    assert!(snap.ssh_connected);
    let sid = snap.session_id.clone();

    // Another user cannot view, use, or close admin's session.
    assert!(
        state
            .diag_sessions
            .status(&state, "alice", Some(&sid), None)
            .await
            .is_err()
    );
    assert!(
        state
            .diag_sessions
            .acquire_exec_lease(&state, "alice", &dm_host_id, "dm", "ai-sess-1", Some(&sid))
            .await
            .is_err()
    );
    assert!(
        state
            .diag_sessions
            .close(&state, "alice", &sid, "hijack")
            .await
            .is_err()
    );

    // Same user cannot reuse dm's session against a different host_id!
    assert!(
        state
            .diag_sessions
            .status(&state, "admin", Some(&sid), Some("other-host-id"))
            .await
            .is_err()
    );
    assert!(
        state
            .diag_sessions
            .acquire_exec_lease(
                &state,
                "admin",
                "other-host-id",
                "other",
                "ai-sess-1",
                Some(&sid)
            )
            .await
            .is_err()
    );

    // 3. Collaborative SSH terminal sharing: opt-in only, read-only, ANSI stripped, secret redacted, cross-user isolated.
    let term_id = state
        .collab_terminals
        .register("admin", &dm_host_id, "dm")
        .await;
    // Output before opt-in sharing MUST NOT be buffered (privacy invariant).
    state
        .collab_terminals
        .record_output(&term_id, b"PRE_SHARE_SECRET=must-never-be-captured\n")
        .await;

    // Default is NOT shared -> AI cannot read terminal output!
    let unshared = state
        .collab_terminals
        .read_shared_output("admin", &dm_host_id, None, 50)
        .await
        .unwrap();
    assert!(unshared.is_empty(), "unshared terminal must not be readable by AI");

    // User explicitly toggles opt-in sharing via REST API.
    let (st, _, share_res) = json_req(
        &app,
        "POST",
        &format!("/api/v1/terminals/{term_id}/share"),
        Some(&cookie),
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "enable terminal share failed: {share_res}");
    assert_eq!(share_res["terminal"]["shared"], true);

    // Record live terminal output AFTER sharing is enabled.
    state
        .collab_terminals
        .record_output(
            &term_id,
            b"\x1b[32mhaproxy status\x1b[0m\nAuthorization: Bearer top-secret-token-99999\n-----BEGIN PRIVATE KEY-----\nabc123\n-----END PRIVATE KEY-----\nRSS=1448MiB\n",
        )
        .await;

    // Now admin's AI can read ANSI-stripped, secret-redacted output.
    let shared = state
        .collab_terminals
        .read_shared_output("admin", &dm_host_id, Some(&term_id), 50)
        .await
        .unwrap();
    assert_eq!(shared.len(), 1);
    let joined = &shared[0].output_redacted;
    assert!(joined.contains("haproxy status"), "joined={joined}");
    assert!(joined.contains("RSS=1448MiB"), "joined={joined}");
    assert!(
        !joined.contains("PRE_SHARE_SECRET"),
        "Pre-share output must never be captured: {joined}"
    );
    assert!(!joined.contains("\x1b["), "ANSI escape codes must be stripped");
    assert!(
        !joined.contains("top-secret-token-99999"),
        "Bearer token must be redacted: {joined}"
    );
    assert!(
        !joined.contains("BEGIN PRIVATE KEY"),
        "Private key must be redacted: {joined}"
    );

    // Cross-user read is rejected; cross-host read is rejected!
    assert!(
        state
            .collab_terminals
            .read_shared_output("alice", &dm_host_id, Some(&term_id), 50)
            .await
            .is_err()
    );
    assert!(
        state
            .collab_terminals
            .read_shared_output("admin", "other-host-id", Some(&term_id), 50)
            .await
            .is_err()
    );

    // 4. Locking the Vault immediately closes all diagnostic sessions and revokes/wipes shared terminal buffers!
    let (st, _, _) = json_req(&app, "POST", "/api/v1/auth/lock", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        state
            .diag_sessions
            .status(&state, "admin", None, None)
            .await
            .unwrap()
            .is_empty(),
        "Vault lock must close all diagnostic sessions"
    );
    let post_lock_terms = state.collab_terminals.list_for_user("admin", None).await;
    assert!(
        post_lock_terms
            .iter()
            .all(|t| !t.shared && t.buffered_lines == 0 && t.buffered_bytes == 0),
        "Vault lock must revoke sharing and wipe all collaborative terminal buffers: {post_lock_terms:?}"
    );

    ssh_handle.shutdown("test complete".into());
}
