use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::server::{self, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, Pty};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tower::ServiceExt;

use aegis_ssh::build_router;
use aegis_ssh::config::Config;
use aegis_ssh::db::Database;
use aegis_ssh::state::AppState;

/// In-process real `russh` SSH server supporting password auth, public key auth,
/// exec channels, interactive PTY shell + resize, and direct-tcpip (ProxyJump).
#[derive(Clone)]
struct TestSshServer {
    accepted_connections: Arc<AtomicUsize>,
    expected_user: String,
    expected_password: String,
    expected_pubkey_fp: Option<String>,
    last_resize: Arc<Mutex<Option<(u32, u32)>>>,
    pty_channels: Arc<Mutex<HashSet<ChannelId>>>,
    label: String,
}

impl server::Server for TestSshServer {
    type Handler = Self;

    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        self.accepted_connections.fetch_add(1, Ordering::SeqCst);
        self.clone()
    }
}

impl server::Handler for TestSshServer {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        if user == self.expected_user && password == self.expected_password {
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        if user != self.expected_user {
            return Ok(server::Auth::reject());
        }
        let fp = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        if self.expected_pubkey_fp.as_deref() == Some(fp.as_str()) {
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

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let addr = format!("{host_to_connect}:{port_to_connect}");
        let mut upstream = TcpStream::connect(&addr).await?;
        reply.accept().await;
        tokio::spawn(async move {
            let mut ssh_stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut upstream).await;
        });
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        *self.last_resize.lock().await = Some((col_width, row_height));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        *self.last_resize.lock().await = Some((col_width, row_height));
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty_channels.lock().await.insert(channel);
        session.channel_success(channel)?;
        let banner = format!("WELCOME:{}\r\n", self.label).into_bytes();
        session.data(channel, banner)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data);
        let out = format!("Linux {}-test 6.8.0 ({})\n", self.label, cmd.trim()).into_bytes();
        session.channel_success(channel)?;
        session.data(channel, out)?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.pty_channels.lock().await.contains(&channel) {
            let mut resp = b"ECHO:".to_vec();
            resp.extend_from_slice(data);
            session.data(channel, resp)?;
        }
        Ok(())
    }
}

struct RunningSshServer {
    port: u16,
    fingerprint: String,
    accepted_connections: Arc<AtomicUsize>,
    last_resize: Arc<Mutex<Option<(u32, u32)>>>,
    shutdown: server::RunningServerHandle,
}

async fn spawn_ssh_server_on(
    port: u16,
    host_key: PrivateKey,
    user: &str,
    password: &str,
    pubkey_fp: Option<String>,
    label: &str,
) -> RunningSshServer {
    let fingerprint = host_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let accepted = Arc::new(AtomicUsize::new(0));
    let last_resize = Arc::new(Mutex::new(None));

    let config = Arc::new(server::Config {
        inactivity_timeout: Some(Duration::from_secs(60)),
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key],
        ..Default::default()
    });

    let mut srv = TestSshServer {
        accepted_connections: accepted.clone(),
        expected_user: user.to_string(),
        expected_password: password.to_string(),
        expected_pubkey_fp: pubkey_fp,
        last_resize: last_resize.clone(),
        pty_channels: Arc::new(Mutex::new(HashSet::new())),
        label: label.to_string(),
    };

    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let actual_port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let running = srv.run_on_socket(config, &listener);
        let _ = tx.send(running.handle());
        let _ = running.await;
    });
    let shutdown = rx.await.unwrap();

    RunningSshServer {
        port: actual_port,
        fingerprint,
        accepted_connections: accepted,
        last_resize,
        shutdown,
    }
}

async fn json_request(
    app: &axum::Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Option<String>, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    let req = if let Some(b) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let set_cookie = res
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }))
    };
    (status, set_cookie, parsed)
}

fn extract_cookie_pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap_or_default().to_string()
}

#[tokio::test]
async fn phase1_end_to_end_vault_tofu_multiplex_proxyjump_and_ws_pty() {
    let tmp = TempDir::new().unwrap();
    let config = Config {
        bind_addr: "127.0.0.1:0".to_string(),
        data_dir: tmp.path().to_path_buf(),
        vault_idle_timeout_secs: 600,
        session_ttl_secs: 3600,
        secure_cookie: false,
        monitor_bg_interval_secs: 20,
        monitor_ws_interval_secs: 2,
        monitor_retention_hours: 24,
    };

    let db = Database::open(&config.db_path()).unwrap();
    // 1. Verify SQLite WAL mode on disk.
    let mode = db.journal_mode().await.unwrap();
    assert_eq!(mode.to_lowercase(), "wal");

    let state = AppState::new(config, db);
    let app = build_router(state.clone());

    // 2. Embedded frontend & API 404 isolation.
    let res = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html =
        String::from_utf8_lossy(&res.into_body().collect().await.unwrap().to_bytes()).into_owned();
    assert!(html.contains("AegisSSH"));

    let (st_404, _, body_404) =
        json_request(&app, "GET", "/api/v1/does-not-exist", None, None).await;
    assert_eq!(st_404, StatusCode::NOT_FOUND);
    assert_eq!(body_404["code"], "NOT_FOUND");

    // 3. Vault setup, HttpOnly session cookie, lock/unlock/logout/login.
    let (st, _, status_body) = json_request(&app, "GET", "/api/v1/auth/status", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status_body["initialized"], false);

    // Simulate a 0.7 vault whose administrator has never been set up.
    state
        .vault
        .setup(
            &state.db,
            zeroize::Zeroizing::new("master-pass-phase1!".to_string()),
        )
        .await
        .unwrap();
    let existing = state
        .vault
        .encrypt(b"legacy", "saved credential")
        .await
        .unwrap();
    state.vault.lock().await;
    let (status, _, _) = json_request(
        &app,
        "POST",
        "/api/v1/auth/login",
        None,
        Some(json!({"master_password":"master-pass-phase1!"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status,_,_)=json_request(&app,"POST","/api/v1/auth/setup",None,Some(json!({"username":"wrong","password":"temporary-example","master_password":"incorrect-master"}))).await;
    assert!(status.is_client_error());
    assert!(!state.vault.is_unlocked().await);
    let (st, set_cookie, setup_body) = json_request(
        &app,
        "POST",
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username":"admin","password":"TEST-only-login-292","master_password": "master-pass-phase1!" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(setup_body["vault_unlocked"], true);
    assert_eq!(setup_body["username"], "admin");
    assert_eq!(
        state
            .vault
            .decrypt(b"legacy", &existing)
            .await
            .unwrap()
            .as_str(),
        "saved credential"
    );
    let raw_set_cookie = set_cookie.expect("must issue Set-Cookie");
    assert!(raw_set_cookie.contains("HttpOnly"));
    assert!(raw_set_cookie.contains("SameSite=Lax"));
    let mut cookie = extract_cookie_pair(&raw_set_cookie);

    // 4. Generate real client Ed25519 keypair + spawn target SSH server.
    let client_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let client_key_pem = client_key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .unwrap()
        .to_string();
    let client_key_fp = client_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();

    let target_host_key_1 = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let target_srv = spawn_ssh_server_on(
        0,
        target_host_key_1,
        "ops",
        "secret-pw-123",
        Some(client_key_fp.clone()),
        "target",
    )
    .await;
    let target_port = target_srv.port;

    // Create host using Private Key auth.
    let (st, _, host_body) = json_request(
        &app,
        "POST",
        "/api/v1/hosts",
        Some(&cookie),
        Some(json!({
            "name": "target-node",
            "hostname": "127.0.0.1",
            "port": target_port,
            "username": "ops",
            "auth_type": "private_key",
            "private_key": client_key_pem,
            "tags": ["prod", "test"],
            "notes": "integration target"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let host_id = host_body["id"].as_str().unwrap().to_string();
    // Ensure secrets are NEVER returned by API.
    let host_json_str = host_body.to_string();
    assert!(!host_json_str.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert_eq!(host_body["has_private_key"], true);
    assert_eq!(host_body["has_password"], false);

    // Manual Lock -> Vault returns 423 Locked; unlock restores access.
    let (st, _, _) = json_request(&app, "POST", "/api/v1/auth/lock", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, locked_body) =
        json_request(&app, "GET", "/api/v1/hosts", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::LOCKED);
    assert_eq!(locked_body["code"], "VAULT_LOCKED");

    let (st, restored, _) = json_request(
        &app,
        "POST",
        "/api/v1/auth/unlock",
        Some(&cookie),
        Some(json!({"username":"admin","password":"TEST-only-login-292"})),
    )
    .await;
    cookie = extract_cookie_pair(&restored.unwrap());
    assert_eq!(st, StatusCode::OK);

    // 5. TOFU first connect + test endpoint.
    let (st, _, test_body) = json_request(
        &app,
        "POST",
        &format!("/api/v1/hosts/{host_id}/test"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "test response: {test_body}");
    assert_eq!(test_body["ok"], true);
    assert_eq!(test_body["fingerprint"], target_srv.fingerprint);
    assert!(
        test_body["remote_uname"]
            .as_str()
            .unwrap()
            .contains("target-test")
    );
    assert_eq!(target_srv.accepted_connections.load(Ordering::SeqCst), 1);

    // 6. Verify TRUE single-connection multiplexing across concurrent exec + 2 PTYs.
    let sess_a = state
        .ssh_pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await
        .unwrap();
    let sess_b = state
        .ssh_pool
        .get_or_connect(&host_id, &state.db, &state.vault)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&sess_a, &sess_b));

    let (_ch1, lease1) = sess_a.open_pty(80, 24, "xterm-256color").await.unwrap();
    let (_ch2, lease2) = sess_b.open_pty(100, 30, "xterm-256color").await.unwrap();
    assert_eq!(sess_a.active_channels(), 2);
    let exec_out = sess_a
        .exec_command("echo multiplexed", Duration::from_secs(5), 1024)
        .await
        .unwrap();
    assert!(exec_out.stdout.contains("echo multiplexed"));
    // Still ONLY 1 TCP/SSH connection ever accepted by target server!
    assert_eq!(target_srv.accepted_connections.load(Ordering::SeqCst), 1);
    drop(lease1);
    drop(lease2);
    assert_eq!(sess_a.active_channels(), 0);

    // 7. WebSocket PTY roundtrip + resize over real HTTP server.
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(http_listener, app.clone()).await;
    });

    let ws_url = format!("ws://127.0.0.1:{http_port}/api/v1/ws/terminal/{host_id}?cols=90&rows=28");
    let mut ws_req = ws_url.into_client_request().unwrap();
    ws_req
        .headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();

    // First message must be JSON ready event.
    let ready_frame = ws_stream.next().await.unwrap().unwrap();
    let ready_json: Value = serde_json::from_str(&ready_frame.into_text().unwrap()).unwrap();
    assert_eq!(ready_json["type"], "ready");
    assert_eq!(ready_json["fingerprint"], target_srv.fingerprint);

    // Receive welcome banner from PTY shell.
    let banner_frame = ws_stream.next().await.unwrap().unwrap();
    assert!(
        String::from_utf8_lossy(&banner_frame.into_data()).contains("WELCOME:target"),
        "expected PTY shell banner"
    );

    // Send resize + binary terminal input.
    ws_stream
        .send(WsMessage::Text(
            json!({ "type": "resize", "cols": 132, "rows": 42 })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    ws_stream
        .send(WsMessage::Binary(b"uname -a\n".to_vec().into()))
        .await
        .unwrap();

    let echo_frame = ws_stream.next().await.unwrap().unwrap();
    assert_eq!(echo_frame.into_data().as_ref(), b"ECHO:uname -a\n");
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(*target_srv.last_resize.lock().await, Some((132, 42)));

    // Still ONLY 1 SSH connection to target even with WebSocket PTY!
    assert_eq!(target_srv.accepted_connections.load(Ordering::SeqCst), 1);
    let _ = ws_stream.close(None).await;
    server_task.abort();

    // 8. ProxyJump test: bastion -> target_srv via SSH direct-tcpip tunnel!
    let bastion_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let bastion_srv =
        spawn_ssh_server_on(0, bastion_key, "jumpuser", "jump-secret", None, "bastion").await;

    let app2 = build_router(state.clone());
    let (st, _, bastion_body) = json_request(
        &app2,
        "POST",
        "/api/v1/hosts",
        Some(&cookie),
        Some(json!({
            "name": "bastion-eu",
            "hostname": "127.0.0.1",
            "port": bastion_srv.port,
            "username": "jumpuser",
            "auth_type": "password",
            "password": "jump-secret"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let bastion_id = bastion_body["id"].as_str().unwrap().to_string();

    let (st, _, jumped_body) = json_request(
        &app2,
        "POST",
        "/api/v1/hosts",
        Some(&cookie),
        Some(json!({
            "name": "target-via-bastion",
            "hostname": "127.0.0.1",
            "port": target_port,
            "username": "ops",
            "auth_type": "password",
            "password": "secret-pw-123",
            "jump_host_id": bastion_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let jumped_id = jumped_body["id"].as_str().unwrap().to_string();

    let (st, _, jump_test) = json_request(
        &app2,
        "POST",
        &format!("/api/v1/hosts/{jumped_id}/test"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "ProxyJump test failed: {jump_test}");
    assert!(
        jump_test["remote_uname"]
            .as_str()
            .unwrap()
            .contains("target-test")
    );
    assert_eq!(bastion_srv.accepted_connections.load(Ordering::SeqCst), 1);

    // 9. Host Key Change Detection (MITM block) + explicit re-trust!
    let _ = json_request(
        &app2,
        "POST",
        &format!("/api/v1/hosts/{host_id}/disconnect"),
        Some(&cookie),
        None,
    )
    .await;
    let _ = json_request(
        &app2,
        "POST",
        &format!("/api/v1/hosts/{jumped_id}/disconnect"),
        Some(&cookie),
        None,
    )
    .await;
    target_srv.shutdown.shutdown("rotate host key".into());
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Restart server on the SAME port with a brand-new host key!
    let rotated_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let rotated_srv = spawn_ssh_server_on(
        target_port,
        rotated_key,
        "ops",
        "secret-pw-123",
        Some(client_key_fp),
        "target-rotated",
    )
    .await;
    assert_ne!(rotated_srv.fingerprint, target_srv.fingerprint);

    // Connecting MUST be blocked with 409 HOST_KEY_MISMATCH!
    let (st, _, mismatch_body) = json_request(
        &app2,
        "POST",
        &format!("/api/v1/hosts/{host_id}/test"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "expected mismatch conflict: {mismatch_body}"
    );
    assert_eq!(mismatch_body["code"], "HOST_KEY_MISMATCH");
    assert_eq!(
        mismatch_body["details"]["expected_fingerprint"],
        target_srv.fingerprint
    );
    assert_eq!(
        mismatch_body["details"]["presented_fingerprint"],
        rotated_srv.fingerprint
    );

    // Explicitly trust rotated fingerprint -> reconnect succeeds!
    let (st, _, _) = json_request(
        &app2,
        "POST",
        &format!("/api/v1/hosts/{host_id}/trust-key"),
        Some(&cookie),
        Some(json!({
            "algorithm": "ssh-ed25519",
            "fingerprint": rotated_srv.fingerprint
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, retest_body) = json_request(
        &app2,
        "POST",
        &format!("/api/v1/hosts/{host_id}/test"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(retest_body["fingerprint"], rotated_srv.fingerprint);

    // 10. Snippets CRUD + Logout/Login check.
    let (st, _, snip) = json_request(
        &app2,
        "POST",
        "/api/v1/snippets",
        Some(&cookie),
        Some(json!({
            "name": "Disk Usage",
            "command": "df -h",
            "description": "Show filesystems",
            "tags": ["ops"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let snip_id = snip["id"].as_str().unwrap().to_string();
    let (st, _, list_snips) =
        json_request(&app2, "GET", "/api/v1/snippets", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_snips.as_array().unwrap().len(), 1);
    let (st, _, _) = json_request(
        &app2,
        "DELETE",
        &format!("/api/v1/snippets/{snip_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Logout clears session & locks vault.
    let (st, _, _) = json_request(&app2, "POST", "/api/v1/auth/logout", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = json_request(&app2, "GET", "/api/v1/hosts", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Administrator sign-in recovers the same vault key.
    let (st, set_cookie2, login_body) = json_request(
        &app2,
        "POST",
        "/api/v1/auth/login",
        None,
        Some(json!({"username":"admin","password":"TEST-only-login-292"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(login_body["vault_unlocked"], true);
    cookie = extract_cookie_pair(&set_cookie2.unwrap());
    let (st, _, hosts_after) =
        json_request(&app2, "GET", "/api/v1/hosts", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hosts_after.as_array().unwrap().len(), 3);

    bastion_srv.shutdown.shutdown("test done".into());
    rotated_srv.shutdown.shutdown("test done".into());
}

#[tokio::test]
async fn legacy_managed_admin_wraps_existing_vault_once() {
    let tmp = TempDir::new().unwrap();
    let mut config = Config::from_env();
    config.data_dir = tmp.path().to_owned();
    let db = Database::open(&config.db_path()).unwrap();
    let state = AppState::new(config, db);
    let app = build_router(state.clone());
    state
        .vault
        .setup(
            &state.db,
            zeroize::Zeroizing::new("old-fixture-pass-581".into()),
        )
        .await
        .unwrap();
    let data = state.vault.encrypt(b"legacy", "saved").await.unwrap();
    state.vault.lock().await;
    let req =
        serde_json::from_value(json!({"username":"admin","password":"login-fixture-575"})).unwrap();
    let (user, password, _) = aegis_ssh::security::identity::prepare_owner(&state, &req)
        .await
        .unwrap();
    state
        .db
        .with_conn(move |c| {
            c.execute(
                "INSERT INTO users(username,password,role) VALUES(?,?,'admin')",
                [user, password],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let login = json!({"username":"admin","password":"login-fixture-575"});
    let mut migrate = login.clone();
    migrate["master_password"] = json!("old-fixture-pass-581");
    let (_, _, status) = json_request(&app, "GET", "/api/v1/auth/status", None, None).await;
    assert_eq!(status["migration"], true);
    for bad in [
        login.clone(),
        json!({"master_password":"old-fixture-pass-581"}),
        json!({"username":"admin","password":"login-fixture-575","master_password":"wrong-migration"}),
    ] {
        let (status, cookie, _) =
            json_request(&app, "POST", "/api/v1/auth/login", None, Some(bad)).await;
        assert!(!status.is_success());
        assert!(cookie.is_none());
        assert!(!state.vault.is_unlocked().await);
    }
    for body in [migrate, login] {
        let (status, cookie, data_auth) =
            json_request(&app, "POST", "/api/v1/auth/login", None, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{data_auth}");
        assert_eq!(data_auth["migration"], false);
        assert_eq!(data_auth["vault_unlocked"], true);
        assert_eq!(
            &*state.vault.decrypt(b"legacy", &data).await.unwrap(),
            "saved"
        );
        if state.db.with_conn(|c|{
            let count=c.execute("INSERT OR IGNORE INTO ai_sessions(id,title,created_at,updated_at) VALUES('interrupted','fixture',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)",[])?;
            if count==1{c.execute("INSERT INTO ai_tasks(id,session_id,user_message,provider,model,actor,status,has_tools) VALUES('test','interrupted','fixture','provider','model','admin','running',1)",[])?;}
            Ok(count)
        }).await.unwrap()==1{
            aegis_ssh::api::runs::recover(&state).await.unwrap();
            let token=extract_cookie_pair(&cookie.unwrap());
            for (action,expected) in [("resume",StatusCode::CONFLICT),("discard",StatusCode::OK)]{
                let (s,_,_)=json_request(&app,"POST","/api/v1/ai/tasks/test",Some(&token),Some(json!({"action":action}))).await;
                assert_eq!(s,expected);
            }
        }
        state.vault.lock().await;
    }
    let meta = state.db.get_vault_meta().await.unwrap().unwrap();
    assert!(meta.password_hash.is_empty() && meta.kdf_salt.is_empty());
}
