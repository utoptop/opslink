//! The real app, WebSocket and SSH transports on isolated loopback ports.
//! The PTY endpoint only echoes bytes, never executes a local shell.
use std::{process::Command, sync::Arc, time::Duration};

use futures_util::{SinkExt, StreamExt};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::tungstenite::{
    Error, Message, client::IntoClientRequest, protocol::CloseFrame,
};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

#[derive(Clone)]
struct EchoPty(mpsc::UnboundedSender<(server::Handle, ChannelId)>);

impl server::Server for EchoPty {
    type Handler = Self;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
}

impl server::Handler for EchoPty {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, pass: &str) -> Result<server::Auth, Self::Error> {
        Ok(if (user, pass) == ("test", "fixture-only") {
            server::Auth::Accept
        } else {
            server::Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)
    }

    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)?;
        let _ = self.0.send((session.handle(), id));
        session.data(id, b"prompt> ".to_vec())
    }

    async fn data(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(id, data.to_vec())
    }
}

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn open(url: &str, cookie: &str) -> Result<Socket, Error> {
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert("Cookie", cookie.parse().unwrap());
    Ok(connect_async(req).await?.0)
}

async fn frame(ws: &mut Socket) -> Message {
    loop {
        match ws.next().await.unwrap().unwrap() {
            Message::Ping(_) => ws.flush().await.unwrap(),
            next => return next,
        }
    }
}

async fn event(ws: &mut Socket) -> Value {
    serde_json::from_str(frame(ws).await.to_text().unwrap()).unwrap()
}

async fn expect_bytes(ws: &mut Socket, expected: &[u8]) {
    let mut actual = Vec::new();
    while actual.len() < expected.len() {
        let Message::Binary(bytes) = frame(ws).await else {
            panic!("expected PTY data")
        };
        actual.extend_from_slice(&bytes);
    }
    assert_eq!(actual, expected);
}

struct Backend(std::process::Child);
impl Drop for Backend {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn terminal_replays_only_missed_bytes_and_honors_session_revocation() {
    timeout(Duration::from_secs(45), exercise())
        .await
        .expect("terminal fixture stalled");
}

async fn exercise() {
    let (tx, mut shells) = mpsc::unbounded_channel();
    let ssh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ssh.local_addr().unwrap().port();
    let ssh_config = Arc::new(server::Config {
        keys: vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()],
        ..Default::default()
    });
    tokio::spawn(async move { EchoPty(tx).run_on_socket(ssh_config, &ssh).await.unwrap() });

    let temp = tempfile::tempdir().unwrap();
    let addr = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let config = temp.path().join("opslink.toml");
    std::fs::write(
        &config,
        format!("[server]\nbind=\"{addr}\"\ndata_dir=\"data\"\n"),
    )
    .unwrap();
    let mut backend = Backend(
        Command::new(env!("CARGO_BIN_EXE_aegis-ssh"))
            .env_clear()
            .current_dir(temp.path())
            .arg("--config")
            .arg(config)
            .spawn()
            .unwrap(),
    );
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let api = format!("http://{addr}/api/v1");
    while http.get(format!("{api}/health")).send().await.is_err() {
        assert!(
            backend.0.try_wait().unwrap().is_none(),
            "backend failed to start"
        );
        sleep(Duration::from_millis(30)).await;
    }
    let login = |action: &str| {
        let request = http
            .post(format!("{api}/auth/{action}"))
            .json(&json!({"username":"admin","password":"Fixture-only-login-473"}));
        async move {
            let response = request.send().await.unwrap().error_for_status().unwrap();
            response
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .find(|s| s.starts_with("aegis_session="))
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned()
        }
    };
    let cookie = login("setup").await;
    let host: Value = http
        .post(format!("{api}/hosts"))
        .header("cookie", &cookie)
        .json(&json!({"name":"test","hostname":"127.0.0.1","port":port,
            "username":"test","auth_type":"password","password":"fixture-only"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let url = format!(
        "ws://{addr}/api/v1/ws/terminal/{}?resumable=true",
        host["id"].as_str().unwrap()
    );
    let mut ws = open(&url, &cookie).await.unwrap();
    let ready = event(&mut ws).await;
    assert_eq!(ready["type"], "ready", "{ready}");
    assert_eq!(ready["resumable"], true);
    assert_eq!(ready["resumed"], false);
    assert_eq!(ready["offset"], 0);
    let id = ready["terminal_id"].as_str().unwrap();
    let (ssh, channel) = shells.recv().await.unwrap();
    let banner = b"prompt> ";
    expect_bytes(&mut ws, banner).await;
    ws.send(Message::Text(r#"{"type":"ping"}"#.into()))
        .await
        .unwrap();
    assert_eq!(event(&mut ws).await["type"], "pong");
    drop(ws); // abrupt transport loss, no Close frame

    sleep(Duration::from_millis(100)).await;
    let missed = "断线期间 🖥️\r\n".as_bytes();
    ssh.data(channel, missed).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    let resume = |offset: usize| format!("{url}&resume_id={id}&offset={offset}");
    let mut ws = open(&resume(banner.len()), &cookie).await.unwrap();
    let ready = event(&mut ws).await;
    assert_eq!(ready["resumed"], true, "{ready}");
    assert_eq!(ready["terminal_id"], id);
    assert_eq!(ready["offset"], banner.len());
    assert_eq!(ready["truncated"], false);
    expect_bytes(&mut ws, missed).await;
    let next = b"echo after reconnect\n";
    ws.send(Message::Binary(next.as_slice().into()))
        .await
        .unwrap();
    expect_bytes(&mut ws, next).await;
    drop(ws);

    let offset = banner.len() + missed.len() + next.len();
    let mut ws = open(&resume(offset), &cookie).await.unwrap();
    let ready = event(&mut ws).await;
    assert_eq!(ready["offset"], offset, "{ready}");
    ws.send(Message::Text(r#"{"type":"ping"}"#.into()))
        .await
        .unwrap();
    assert_eq!(event(&mut ws).await["type"], "pong");
    ws.close(Some(CloseFrame {
        code: 4000.into(),
        reason: "close".into(),
    }))
    .await
    .unwrap();
    let _ = ws.next().await;
    let mut closed = open(&resume(offset), &cookie).await.unwrap();
    assert_eq!(event(&mut closed).await["code"], "TERMINAL_GONE");
    assert!(shells.try_recv().is_err(), "resume opened an extra shell");

    let mut cookie = cookie;
    for (action, expected_status) in [("lock", 423), ("logout", 401)] {
        let mut ws = open(&url, &cookie).await.unwrap();
        let ready = event(&mut ws).await;
        let id = ready["terminal_id"].as_str().unwrap();
        let url = format!("{url}&resume_id={id}&offset=0");
        drop(ws);
        http.post(format!("{api}/auth/{action}"))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert!(
            matches!(open(&url, &cookie).await, Err(Error::Http(r)) if r.status() == expected_status)
        );
        cookie = login("login").await;
        let mut revoked = open(&url, &cookie).await.unwrap();
        assert_eq!(event(&mut revoked).await["code"], "TERMINAL_GONE");
    }
}
