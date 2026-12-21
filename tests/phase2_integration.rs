use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode as SftpStatus, Version,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tower::ServiceExt;

use aegis_ssh::build_router;
use aegis_ssh::config::Config;
use aegis_ssh::db::Database;
use aegis_ssh::state::AppState;

/// Real filesystem-backed `russh-sftp` server handler rooted at a temporary directory.
struct LocalFsSftp {
    root: PathBuf,
    next_handle: u64,
    open_files: HashMap<SftpHandle, PathBuf>,
    open_dirs: HashMap<SftpHandle, Option<Vec<File>>>,
}

impl LocalFsSftp {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            next_handle: 1,
            open_files: HashMap::new(),
            open_dirs: HashMap::new(),
        }
    }

    fn alloc_handle(&mut self) -> SftpHandle {
        let id = self.next_handle;
        self.next_handle += 1;
        SftpHandle::from(format!("h{id}"))
    }

    fn resolve(&self, raw: &str) -> PathBuf {
        let p = Path::new(raw);
        if raw == "." || raw.is_empty() || raw == "/" {
            return self.root.clone();
        }
        if p.starts_with(&self.root) {
            return p.to_path_buf();
        }
        self.root.join(raw.trim_start_matches('/'))
    }

    fn attrs_for(path: &Path) -> Result<FileAttributes, SftpStatus> {
        let meta = std::fs::symlink_metadata(path).map_err(|_| SftpStatus::NoSuchFile)?;
        Ok(FileAttributes::from(&meta))
    }

    fn ok_status(id: u32) -> Status {
        Status {
            id,
            status_code: SftpStatus::Ok,
            error_message: "Ok".to_string(),
            language_tag: "en".to_string(),
        }
    }
}

impl russh_sftp::server::Handler for LocalFsSftp {
    type Error = SftpStatus;

    fn unimplemented(&self) -> Self::Error {
        SftpStatus::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let resolved = self.resolve(&path);
        let canonical = resolved.to_string_lossy().into_owned();
        Ok(Name {
            id,
            files: vec![File::dummy(canonical)],
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let p = self.resolve(&path);
        Ok(Attrs {
            id,
            attrs: Self::attrs_for(&p)?,
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let p = self.open_files.get(&handle).ok_or(SftpStatus::Failure)?;
        Ok(Attrs {
            id,
            attrs: Self::attrs_for(p)?,
        })
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let dir = self.resolve(&path);
        let mut entries = Vec::new();
        for item in std::fs::read_dir(&dir).map_err(|_| SftpStatus::NoSuchFile)? {
            let item = item.map_err(|_| SftpStatus::Failure)?;
            let name = item.file_name().to_string_lossy().into_owned();
            let attrs = Self::attrs_for(&item.path())?;
            entries.push(File::new(name, attrs));
        }
        let handle = self.alloc_handle();
        self.open_dirs.insert(handle.clone(), Some(entries));
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let slot = self.open_dirs.get_mut(&handle).ok_or(SftpStatus::Failure)?;
        match slot.take() {
            Some(files) => Ok(Name { id, files }),
            None => Err(SftpStatus::Eof),
        }
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let p = self.resolve(&filename);
        if pflags.contains(OpenFlags::CREATE) || pflags.contains(OpenFlags::TRUNCATE) {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if pflags.contains(OpenFlags::TRUNCATE) || !p.exists() {
                std::fs::write(&p, b"").map_err(|_| SftpStatus::Failure)?;
            }
        } else if !p.exists() {
            return Err(SftpStatus::NoSuchFile);
        }
        let handle = self.alloc_handle();
        self.open_files.insert(handle.clone(), p);
        Ok(Handle { id, handle })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let p = self.open_files.get(&handle).ok_or(SftpStatus::Failure)?;
        let bytes = std::fs::read(p).map_err(|_| SftpStatus::Failure)?;
        let start = offset as usize;
        if start >= bytes.len() {
            return Err(SftpStatus::Eof);
        }
        let end = (start + len as usize).min(bytes.len());
        Ok(Data {
            id,
            data: bytes[start..end].to_vec(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let p = self.open_files.get(&handle).ok_or(SftpStatus::Failure)?;
        let mut buf = std::fs::read(p).unwrap_or_default();
        let start = offset as usize;
        let end = start + data.len();
        if buf.len() < end {
            buf.resize(end, 0);
        }
        buf[start..end].copy_from_slice(&data);
        std::fs::write(p, buf).map_err(|_| SftpStatus::Failure)?;
        Ok(Self::ok_status(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.open_files.remove(&handle);
        self.open_dirs.remove(&handle);
        Ok(Self::ok_status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let p = self.resolve(&path);
        std::fs::create_dir(&p).map_err(|_| SftpStatus::Failure)?;
        Ok(Self::ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        let p = self.resolve(&path);
        std::fs::remove_dir(&p).map_err(|_| SftpStatus::Failure)?;
        Ok(Self::ok_status(id))
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        let p = self.resolve(&filename);
        std::fs::remove_file(&p).map_err(|_| SftpStatus::Failure)?;
        Ok(Self::ok_status(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        std::fs::rename(self.resolve(&oldpath), self.resolve(&newpath))
            .map_err(|_| SftpStatus::Failure)?;
        Ok(Self::ok_status(id))
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let p = self.resolve(&path);
        if let Some(mode) = attrs.permissions {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode & 0o7777))
                .map_err(|_| SftpStatus::Failure)?;
        }
        Ok(Self::ok_status(id))
    }
}

/// Real `russh` test SSH server combining SFTP subsystem + agentless monitor & Docker exec.
#[derive(Clone)]
struct Phase2SshServer {
    sftp_root: PathBuf,
    tcp_accepts: Arc<AtomicUsize>,
    sftp_opens: Arc<AtomicUsize>,
    sample_tick: Arc<AtomicUsize>,
    restarted_containers: Arc<Mutex<Vec<String>>>,
    pending_channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl server::Server for Phase2SshServer {
    type Handler = Self;

    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        self.tcp_accepts.fetch_add(1, Ordering::SeqCst);
        Self {
            sftp_root: self.sftp_root.clone(),
            tcp_accepts: self.tcp_accepts.clone(),
            sftp_opens: self.sftp_opens.clone(),
            sample_tick: self.sample_tick.clone(),
            restarted_containers: self.restarted_containers.clone(),
            pending_channels: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl server::Handler for Phase2SshServer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        let expected =
            std::fs::read_to_string(self.sftp_root.join("collector.pub")).unwrap_or_default();
        Ok(
            if user == "ops" && expected.contains(&key.public_key.to_openssh().unwrap()) {
                server::Auth::Accept
            } else {
                server::Auth::reject()
            },
        )
    }
    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        if user == "ops" && password == "phase2-pass" {
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pending_channels
            .lock()
            .await
            .insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            self.sftp_opens.fetch_add(1, Ordering::SeqCst);
            if let Some(channel) = self.pending_channels.lock().await.remove(&channel_id) {
                session.channel_success(channel_id)?;
                let handler = LocalFsSftp::new(self.sftp_root.clone());
                tokio::spawn(async move {
                    russh_sftp::server::run(channel.into_stream(), handler).await;
                });
                return Ok(());
            }
        }
        session.channel_failure(channel_id)?;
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
            let n = self.sample_tick.fetch_add(1, Ordering::SeqCst) as u64;
            let user = 1000 + n * 300;
            let idle = 8000 + n * 700;
            let rx = 100_000 + n * 50_000;
            let tx = 50_000 + n * 25_000;
            let out = format!(
                "===AEGIS_OS===\nLinux node-p2 6.8.0 x86_64\n\
                 ===AEGIS_UPTIME===\n86400.0 172800.0\n\
                 ===AEGIS_CPU===\ncpu  {user} 0 100 {idle} 0 0 0 0 0 0\ncpu0 500 0 50 4000 0 0 0 0 0 0\ncpu1 500 0 50 4000 0 0 0 0 0 0\n\
                 ===AEGIS_LOAD===\n0.35 0.25 0.15 1/120 456\n\
                 ===AEGIS_MEM===\nMemTotal: 4000000 kB\nMemAvailable: 2000000 kB\nSwapTotal: 1000000 kB\nSwapFree: 800000 kB\n\
                 ===AEGIS_DISK===\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 50000000 20000000 30000000 40% /\n\
                 ===AEGIS_NET===\nInter-| Receive | Transmit\n eth0: {rx} 10 0 0 0 0 0 0 {tx} 10 0 0 0 0 0 0\n\
                 ===AEGIS_PORTS===\nNetid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\ntcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:((\"aegis\",pid=42,fd=3))\n\
                 ===AEGIS_DOCKER===\nDOCKER_OK\nweb-app-1\tweb-app\tnginx:1.27\trunning\tUp 2h\t0.0.0.0:80->80/tcp\t2026-12-17\n\
                 ===AEGIS_DOCKER_STATS===\nweb-app-1\t1.50%\t32MiB / 4GiB\t0.80%\t1MB / 2MB\t0B / 0B\t4\n"
            );
            session.data(channel, out.into_bytes())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        } else if cmd == "docker compose ls --all --format json" {
            session.data(
                channel,
                br#"[{"Name":"demo","Status":"running(1)","ConfigFiles":"/app/compose.yaml"}]"#
                    .to_vec(),
            )?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        } else if cmd.ends_with(" ps --all --format json") {
            // A restart brings the service back. The simulated stop also exits
            // successfully but leaves it running, and must fail verification.
            session.data(
                channel,
                br#"[{"Name":"demo-web-1","State":"running","Health":"healthy"}]"#.to_vec(),
            )?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        } else if cmd.ends_with("config --format json")
            || cmd.starts_with("docker image inspect ")
            || cmd.starts_with("docker buildx imagetools inspect ")
        {
            let out = if cmd.ends_with("config --format json") {
                json!({"services":{"web":{"image":"example/web:stable","environment":{"PRIVATE":"test-secret"},"depends_on":{"db":{}},"networks":{"demo":{}}}}}).to_string()
            } else if cmd.starts_with("docker image inspect ") {
                format!("example/web@sha256:{}", "a".repeat(64))
            } else {
                format!("Digest: sha256:{}", "b".repeat(64))
            };
            session.data(channel, out.into_bytes())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        } else if cmd.starts_with("docker inspect ") {
            let cid = cmd.trim_start_matches("docker inspect ").trim();
            let payload = json!([{ "Id": cid, "Name": "/web-app", "State": { "Running": true } }]);
            session.data(channel, payload.to_string().into_bytes())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        } else if cmd.starts_with("docker restart ") {
            let cid = cmd.trim_start_matches("docker restart ").trim().to_string();
            self.restarted_containers.lock().await.push(cid.clone());
            session.data(channel, format!("{cid}\n").into_bytes())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        } else if cmd.starts_with("docker logs -f ") {
            let handle = session.handle();
            tokio::spawn(async move {
                let _ = handle
                    .data(
                        channel,
                        b"2026-12-17T04:00:00Z INFO server started\n".to_vec(),
                    )
                    .await;
                let _ = handle
                    .extended_data(
                        channel,
                        1,
                        b"2026-12-17T04:00:01Z WARN minor cache miss\n".to_vec(),
                    )
                    .await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            });
        } else {
            session.data(channel, b"ok\n".to_vec())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }
}

async fn json_req(
    app: &axum::Router,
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
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, set_cookie, val)
}

#[tokio::test]
async fn phase2_end_to_end_reused_sftp_streaming_monitor_ws_and_docker() {
    let data_dir = TempDir::new().unwrap();
    let remote_fs = TempDir::new().unwrap();
    std::fs::write(remote_fs.path().join("hello.txt"), "initial content").unwrap();

    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let sftp_opens = Arc::new(AtomicUsize::new(0));
    let restarted = Arc::new(Mutex::new(Vec::new()));

    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let srv_cfg = Arc::new(server::Config {
        inactivity_timeout: Some(Duration::from_secs(60)),
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key],
        ..Default::default()
    });
    let mut srv = Phase2SshServer {
        sftp_root: remote_fs.path().to_path_buf(),
        tcp_accepts: tcp_accepts.clone(),
        sftp_opens: sftp_opens.clone(),
        sample_tick: Arc::new(AtomicUsize::new(0)),
        restarted_containers: restarted.clone(),
        pending_channels: Arc::new(Mutex::new(HashMap::new())),
    };

    let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_port = ssh_listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let running = srv.run_on_socket(srv_cfg, &ssh_listener);
        let _ = tx.send(running.handle());
        let _ = running.await;
    });
    let ssh_shutdown = rx.await.unwrap();

    let config = Config {
        bind_addr: "127.0.0.1:0".to_string(),
        data_dir: data_dir.path().to_path_buf(),
        vault_idle_timeout_secs: 600,
        session_ttl_secs: 3600,
        secure_cookie: false,
        monitor_bg_interval_secs: 20,
        monitor_ws_interval_secs: 1,
        monitor_retention_hours: 24,
    };
    let db = Database::open(&config.db_path()).unwrap();
    let state = AppState::new(config, db);
    let app = build_router(state.clone());

    // Setup vault & create host
    let (st, set_cookie, _) = json_req(
        &app,
        "POST",
        "/api/v1/auth/setup",
        None,
        Some(json!({ "username":"admin","password":"TEST-only-login-292","master_password": "phase2-master-password!" })),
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
            "name": "node-p2",
            "hostname": "127.0.0.1",
            "port": ssh_port,
            "username": "ops",
            "auth_type": "password",
            "password": "phase2-pass"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let host_id = host["id"].as_str().unwrap().to_string();

    // --- 1. SFTP Full Lifecycle (connection-level reused SFTP session!) ---
    let (st, _, listed) = json_req(
        &app,
        "GET",
        &format!("/api/v1/hosts/{host_id}/sftp/list?path=."),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "sftp list failed: {listed}");
    let cwd = listed["cwd"].as_str().unwrap().to_string();
    assert!(
        listed["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "hello.txt")
    );

    // mkdir
    let dir_path = format!("{cwd}/conf.d");
    let (st, _, _) = json_req(
        &app,
        "POST",
        &format!("/api/v1/hosts/{host_id}/sftp/mkdir"),
        Some(&cookie),
        Some(json!({ "path": dir_path })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // write + read config file
    let cfg_path = format!("{dir_path}/nginx.conf");
    let cfg_body = "server {\n  listen 443 ssl;\n}\n";
    let (st, _, _) = json_req(
        &app,
        "PUT",
        &format!("/api/v1/hosts/{host_id}/sftp/write"),
        Some(&cookie),
        Some(json!({ "path": cfg_path, "content": cfg_body })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, read_res) = json_req(
        &app,
        "GET",
        &format!("/api/v1/hosts/{host_id}/sftp/read?path={cfg_path}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(read_res["content"], cfg_body);

    // chmod + rename
    let (st, _, chmod_res) = json_req(
        &app,
        "POST",
        &format!("/api/v1/hosts/{host_id}/sftp/chmod"),
        Some(&cookie),
        Some(json!({ "path": cfg_path, "mode": "600" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(chmod_res["mode"], "0600");
    let actual_mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(actual_mode, 0o600);

    let renamed_path = format!("{dir_path}/site.conf");
    let (st, _, _) = json_req(
        &app,
        "POST",
        &format!("/api/v1/hosts/{host_id}/sftp/rename"),
        Some(&cookie),
        Some(json!({ "from": cfg_path, "to": renamed_path })),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(Path::new(&renamed_path).exists());

    // Streaming binary upload (256 KiB) + streaming download byte-for-byte check!
    let blob: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    let blob_path = format!("{cwd}/payload.bin");
    let upload_req = Request::builder()
        .method("POST")
        .uri(format!(
            "/api/v1/hosts/{host_id}/sftp/upload?path={blob_path}"
        ))
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(blob.clone()))
        .unwrap();
    let upload_res = app.clone().oneshot(upload_req).await.unwrap();
    assert_eq!(upload_res.status(), StatusCode::OK);

    let dl_req = Request::builder()
        .method("GET")
        .uri(format!(
            "/api/v1/hosts/{host_id}/sftp/download?path={blob_path}"
        ))
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let dl_res = app.clone().oneshot(dl_req).await.unwrap();
    assert_eq!(dl_res.status(), StatusCode::OK);
    assert!(
        dl_res
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("payload.bin")
    );
    let dl_bytes = dl_res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(dl_bytes.as_ref(), blob.as_slice());

    // Recursive delete directory via SFTP
    let (st, _, _) = json_req(
        &app,
        "DELETE",
        &format!("/api/v1/hosts/{host_id}/sftp/entry?path={dir_path}&recursive=true"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(!Path::new(&dir_path).exists());

    // Verify TRUE connection-level reuse: ALL 9+ SFTP ops used 1 TCP connection and 1 SFTP subsystem!
    assert_eq!(tcp_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(sftp_opens.load(Ordering::SeqCst), 1);

    // --- 2. Live 2s Monitor WebSocket + SQLite Persistence + Docker Controls ---
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let app_for_srv = app.clone();
    let http_task = tokio::spawn(async move {
        let _ = axum::serve(http_listener, app_for_srv).await;
    });

    let mon_url = format!("ws://127.0.0.1:{http_port}/api/v1/ws/monitor/{host_id}");
    let mut mon_req = mon_url.into_client_request().unwrap();
    mon_req
        .headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    let (mut mon_ws, _) = tokio_tungstenite::connect_async(mon_req).await.unwrap();

    // Frame 1: history
    let f1: Value =
        serde_json::from_str(&mon_ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(f1["type"], "history");

    // Frame 2: initial baseline snapshot (persisted!)
    let f2: Value =
        serde_json::from_str(&mon_ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(f2["type"], "snapshot");
    assert_eq!(f2["data"]["mem_used_percent"], 50.0);
    assert_eq!(f2["data"]["docker_available"], true);
    assert_eq!(f2["data"]["containers"][0]["name"], "web-app");

    // Frame 3: fast 450ms delta snapshot with computed CPU% and Net throughput!
    let f3: Value =
        serde_json::from_str(&mon_ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(f3["type"], "snapshot");
    let cpu = f3["data"]["cpu_percent"].as_f64().unwrap();
    assert!(
        (cpu - 30.0).abs() < 0.5,
        "expected ~30% CPU delta, got {cpu}"
    );
    assert!(f3["data"]["net_rx_bps"].as_f64().unwrap() > 0.0);
    assert!(f3["data"]["net_tx_bps"].as_f64().unwrap() > 0.0);
    let _ = mon_ws.close(None).await;

    // Verify persisted SQLite history API
    let (st, _, hist) = json_req(
        &app,
        "GET",
        &format!("/api/v1/hosts/{host_id}/metrics/history?limit=10"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!hist.as_array().unwrap().is_empty());

    // --- 3. Docker Inspect, Confirmed Action, Injection Protection & Streaming Logs -f ---
    let (st, _, insp) = json_req(
        &app,
        "GET",
        &format!("/api/v1/hosts/{host_id}/docker/containers/web-app-1/inspect"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(insp[0]["Id"], "web-app-1");

    // Unconfirmed action MUST fail with 400!
    let (st, _, _) = json_req(
        &app,
        "POST",
        &format!("/api/v1/hosts/{host_id}/docker/containers/web-app-1/action"),
        Some(&cookie),
        Some(json!({ "action": "restart", "confirm": false })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Malicious container ID injection MUST fail with 400!
    let (st, _, _) = json_req(
        &app,
        "POST",
        &format!("/api/v1/hosts/{host_id}/docker/containers/bad;id/action"),
        Some(&cookie),
        Some(json!({ "action": "restart", "confirm": true })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Confirmed restart succeeds!
    let (st, _, act_res) = json_req(
        &app,
        "POST",
        &format!("/api/v1/hosts/{host_id}/docker/containers/web-app-1/action"),
        Some(&cookie),
        Some(json!({ "action": "restart", "confirm": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "docker action failed: {act_res}");
    assert_eq!(restarted.lock().await.as_slice(), &["web-app-1"]);

    // Streaming docker logs -f via WebSocket
    let logs_url =
        format!("ws://127.0.0.1:{http_port}/api/v1/ws/docker/{host_id}/logs/web-app-1?tail=50");
    let mut logs_req = logs_url.into_client_request().unwrap();
    logs_req
        .headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    let (mut logs_ws, _) = tokio_tungstenite::connect_async(logs_req).await.unwrap();

    let l_ready: Value =
        serde_json::from_str(&logs_ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(l_ready["type"], "ready");

    let mut combined_logs = String::new();
    while let Some(Ok(frame)) = logs_ws.next().await {
        if let Ok(text) = frame.into_text() {
            let v: Value = serde_json::from_str(&text).unwrap();
            if v["type"] == "log" {
                combined_logs.push_str(v["data"].as_str().unwrap_or(""));
            } else if v["type"] == "end" {
                break;
            }
        }
    }
    assert!(combined_logs.contains("INFO server started"));
    assert!(combined_logs.contains("WARN minor cache miss"));

    let compose = format!("/api/v1/hosts/{host_id}/compose");
    for (action, project, confirmation, expected) in [
        ("list", "", "", 200),
        ("topology", "demo", "", 200),
        ("registry", "demo", "", 200),
        ("stop", "demo", "", 400),
        ("restart", "demo", "demo", 200),
        ("stop", "demo", "demo", 502),
        ("ps", "demo;wrong", "", 400),
        ("unexpected", "demo", "demo", 400),
    ] {
        let (st, _, body) = json_req(
            &app,
            "POST",
            &compose,
            Some(&cookie),
            Some(json!({"action":action,"project":project,"confirm":confirmation})),
        )
        .await;
        assert_eq!(st.as_u16(), expected, "{body}");
        if matches!(action, "topology" | "registry") {
            assert!(!body.to_string().contains("test-secret"));
            let web = &body["services"][0];
            assert_eq!(web["depends"], json!(["db"]));
            assert_eq!(web["networks"], json!(["demo"]));
            assert_eq!(
                web["status"],
                if action == "registry" {
                    "changed"
                } else {
                    "unknown"
                }
            );
        }
    }
    // Interactive, collector, approved Docker action and two Compose jobs.
    let accepted_before_lock = tcp_accepts.load(Ordering::SeqCst);
    assert_eq!(accepted_before_lock, 5);
    let (st, _, _) = json_req(&app, "POST", "/api/v1/auth/lock", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!state.vault.is_unlocked().await);
    assert!(!state.ssh_pool.host_status(&host_id).await.connected);
    let before = state.monitor.latest_snapshot(&host_id).await.unwrap();
    // A warm manual SSH connection cannot become a persistent grant by surviving a lock.
    assert!(matches!(
        state.monitor.background(&host_id, &state).await,
        Err(aegis_ssh::error::AppError::VaultLocked)
    ));
    assert_eq!(
        state
            .monitor
            .latest_snapshot(&host_id)
            .await
            .unwrap()
            .sampled_at,
        before.sampled_at
    );
    let (st, _, summary) = json_req(&app, "GET", "/api/v1/ops/status", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(summary["hosts"][0]["live"], false);
    assert_eq!(summary["hosts"][0]["collection_status"], "vault_locked");
    let (st, _, _) = json_req(&app, "GET", "/api/v1/hosts", Some(&cookie), None).await;
    assert_eq!(st, StatusCode::LOCKED);
    assert_eq!(tcp_accepts.load(Ordering::SeqCst), accepted_before_lock);

    let (st, restored, _) = json_req(
        &app,
        "POST",
        "/api/v1/auth/unlock",
        Some(&cookie),
        Some(json!({"username":"admin","password":"TEST-only-login-292"})),
    )
    .await;
    let cookie = restored.unwrap().split(';').next().unwrap().to_owned();
    assert_eq!(st, StatusCode::OK);
    let (st, _, body) = json_req(
        &app,
        "POST",
        &format!("/api/v1/hosts/{host_id}/collector"),
        Some(&cookie),
        Some(json!({"action":"generate"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let line = body["line"].as_str().unwrap();
    assert!(line.starts_with("restrict,command="));
    std::fs::write(remote_fs.path().join("collector.pub"), line).unwrap();
    state.vault.lock().await;
    let cold = AppState::new(
        (*state.config).clone(),
        Database::open(&state.config.db_path()).unwrap(),
    );
    assert!(!cold.vault.is_unlocked().await);
    cold.monitor.background(&host_id, &cold).await.unwrap();
    assert!(!cold.ssh_pool.host_status(&host_id).await.connected);
    assert!(!cold.vault.is_unlocked().await);
    http_task.abort();
    ssh_shutdown.shutdown("phase2 done".into());
}

#[tokio::test]
async fn phase2_cross_host_streaming_sftp_transfer() {
    let data_dir = TempDir::new().unwrap();
    let fs_a = TempDir::new().unwrap();
    let fs_b = TempDir::new().unwrap();

    // Seed Server A with a large binary/text payload + nested directory.
    let big_payload = "CROSS-HOST-STREAMING-CHUNK-0123456789\n".repeat(4000); // ~152 KiB
    std::fs::write(fs_a.path().join("release.tar.txt"), &big_payload).unwrap();
    std::fs::create_dir_all(fs_a.path().join("deploy/conf")).unwrap();
    std::fs::write(fs_a.path().join("deploy/conf/app.toml"), "port = 8080\n").unwrap();
    std::fs::create_dir_all(fs_b.path().join("incoming")).unwrap();

    // Boot two independent in-process SSH/SFTP servers (Host A and Host B).
    let mut ports = Vec::new();
    let mut shutdowns = Vec::new();
    for root in [fs_a.path().to_path_buf(), fs_b.path().to_path_buf()] {
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let cfg = Arc::new(server::Config {
            inactivity_timeout: Some(Duration::from_secs(60)),
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            keys: vec![host_key],
            ..Default::default()
        });
        let mut srv = Phase2SshServer {
            sftp_root: root,
            tcp_accepts: Arc::new(AtomicUsize::new(0)),
            sftp_opens: Arc::new(AtomicUsize::new(0)),
            sample_tick: Arc::new(AtomicUsize::new(0)),
            restarted_containers: Arc::new(Mutex::new(Vec::new())),
            pending_channels: Arc::new(Mutex::new(HashMap::new())),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ports.push(listener.local_addr().unwrap().port());
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let running = srv.run_on_socket(cfg, &listener);
            let _ = tx.send(running.handle());
            let _ = running.await;
        });
        shutdowns.push(rx.await.unwrap());
    }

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
        Some(json!({ "username":"admin","password":"TEST-only-login-292","master_password": "sftp-transfer-master!" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = set_cookie.unwrap().split(';').next().unwrap().to_string();

    let (st, _, host_a) = json_req(
        &app,
        "POST",
        "/api/v1/hosts",
        Some(&cookie),
        Some(json!({
            "name": "host-a",
            "hostname": "127.0.0.1",
            "port": ports[0],
            "username": "ops",
            "auth_type": "password",
            "password": "phase2-pass"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let host_a_id = host_a["id"].as_str().unwrap().to_string();

    let (st, _, host_b) = json_req(
        &app,
        "POST",
        "/api/v1/hosts",
        Some(&cookie),
        Some(json!({
            "name": "host-b",
            "hostname": "127.0.0.1",
            "port": ports[1],
            "username": "ops",
            "auth_type": "password",
            "password": "phase2-pass"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let host_b_id = host_b["id"].as_str().unwrap().to_string();

    // Transfer both a 152 KiB file and a nested folder from Host A -> Host B:/incoming!
    let src_file = fs_a
        .path()
        .join("release.tar.txt")
        .to_string_lossy()
        .to_string();
    let src_dir = fs_a.path().join("deploy").to_string_lossy().to_string();
    let dst_dir = fs_b.path().join("incoming").to_string_lossy().to_string();

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/sftp/transfer")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "source_host_id": host_a_id,
                "source_paths": [src_file, src_dir],
                "dest_host_id": host_b_id,
                "dest_dir": dst_dir,
            })
            .to_string(),
        ))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let sse_text =
        String::from_utf8_lossy(&res.into_body().collect().await.unwrap().to_bytes()).into_owned();
    let done_line = sse_text
        .lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .filter_map(|raw| serde_json::from_str::<Value>(raw.trim()).ok())
        .find(|v| v["type"] == "done")
        .expect("transfer must emit done SSE event");
    assert_eq!(done_line["files_transferred"], 2);
    assert_eq!(done_line["dirs_created"], 2);

    // Verify exact file contents landed on Server B!
    let transferred_big =
        std::fs::read_to_string(fs_b.path().join("incoming/release.tar.txt")).unwrap();
    assert_eq!(transferred_big, big_payload);
    let transferred_nested =
        std::fs::read_to_string(fs_b.path().join("incoming/deploy/conf/app.toml")).unwrap();
    assert_eq!(transferred_nested, "port = 8080\n");

    for h in shutdowns {
        h.shutdown("transfer test done".into());
    }
}
