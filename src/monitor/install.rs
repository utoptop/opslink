//! Outbound monitoring enrollment. Tokens are delivered only via SSH stdin.
use super::agent;
use crate::{
    config,
    error::{AppError, AppResult},
    security::auth::UnlockedAuth,
    ssh::SshPool,
    state::AppState,
};
use axum::{Json, extract::State};
use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    io::{IsTerminal, Write},
    time::Duration,
};
use zeroize::Zeroizing;

const INSTALLER: &str = include_str!("install_agent.sh");
const COMMAND: &str = r#"if [ "$(uname -s)" = Darwin ] || [ "$(id -u)" = 0 ]; then exec /bin/sh -s; else exec sudo -n /bin/sh -s; fi"#;

fn origin() -> AppResult<String> {
    let raw = config::value("OPSLINK_PUBLIC_URL").unwrap_or_default();
    let u = url::Url::parse(&raw)
        .ok()
        .filter(|u| {
            u.scheme() == "https"
                && u.has_host()
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
                && u.path() == "/"
        })
        .ok_or_else(|| {
            AppError::BadRequest(
                "请在 opslink.toml 设置可从目标机访问的 HTTPS server.public_url".into(),
            )
        })?;
    Ok(u.origin().ascii_serialization())
}

fn payload(host: &str, token: String, url: &str) -> AppResult<Zeroizing<String>> {
    let input = json!({"agent":agent::source()?,"host_id":host,"token":token,"url":url});
    let body = Zeroizing::new(STANDARD.encode(serde_json::to_vec(&input)?));
    Ok(Zeroizing::new(
        INSTALLER.replace("__OPSLINK_PAYLOAD__", body.as_str()),
    ))
}

pub(super) fn expire(c: &Connection) -> AppResult<()> {
    let tx = c.unchecked_transaction()?;
    tx.execute("DELETE FROM agent_installs WHERE expires<=unixepoch()", [])?;
    tx.execute("UPDATE jobs SET status='failed',report='未收到首份采样，请检查服务和上报地址',finished=unixepoch()
        WHERE kind='agent.deploy' AND status='running' AND NOT EXISTS(SELECT 1 FROM agent_installs WHERE job=jobs.id)",[])?;
    tx.commit()?;
    Ok(())
}

fn stage(
    c: &Connection,
    host: &str,
    digest: &str,
    actor: &str,
    stamp: &str,
    first_only: bool,
) -> AppResult<i64> {
    expire(c)?;
    let tx = c.unchecked_transaction()?;
    let job=tx.query_row("INSERT INTO jobs(kind,target,actor,report)
         SELECT 'agent.deploy',id,?1,'正在安装，等待首份采样' FROM hosts WHERE id=?2 AND updated_at=?3
           AND NOT EXISTS(SELECT 1 FROM agent_installs WHERE host_id=?2)
           AND (?4=0 OR NOT EXISTS(SELECT 1 FROM agents WHERE host_id=?2))
         RETURNING id",params![actor,host,stamp,first_only],|r|r.get(0)).optional()?
         .ok_or_else(||AppError::Conflict("主机已变更、已注册或正在部署，请刷新后确认".into()))?;
    tx.execute(
        "INSERT INTO agent_installs(host_id,digest,job,expires) VALUES(?,?,?,unixepoch()+180)",
        params![host, digest, job],
    )?;
    tx.commit()?;
    Ok(job)
}

/// Local SQLite operator, first enrollment only. Used when the controller is
/// locked and the operator already has independent SSH access to both hosts.
/// Fail closed on a changed target or an existing credential. No SSH key or
/// vault data is exported. The installer must be piped directly into SSH.
pub fn prepare_local(args: &[String]) -> anyhow::Result<()> {
    anyhow::ensure!(
        (4..=5).contains(&args.len()),
        "--prepare-agent <name> <hostname> <port> <username> [jump-host-name]"
    );
    anyhow::ensure!(
        !std::io::stdout().is_terminal(),
        "Pipe installer directly into verified SSH"
    );
    anyhow::ensure!(
        config::file_loaded()
            && config::value("OPSLINK_DATABASE_ENGINE").unwrap_or_else(|_| "sqlite".into())
                == "sqlite",
        "Local enrollment requires the configured SQLite deployment"
    );
    let c = Connection::open_with_flags(
        config::Config::from_env().db_path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
    )?;
    c.busy_timeout(Duration::from_secs(5))?;
    c.execute_batch("PRAGMA foreign_keys=ON")?;
    let matches=c.prepare("SELECT h.id,h.updated_at FROM hosts h LEFT JOIN hosts j ON h.jump_host_id=j.id
          WHERE h.name=?1 AND h.hostname=?2 AND h.port=?3 AND h.username=?4
          AND ((?5 IS NULL AND h.jump_host_id IS NULL) OR
               (j.name=?5 AND j.jump_host_id IS NULL AND (SELECT count(*) FROM hosts WHERE name=?5)=1))")?
        .query_map(params![args[0],args[1],args[2].parse::<u16>()?,args[3],args.get(4)],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?
        .collect::<Result<Vec<_>,_>>()?;
    anyhow::ensure!(matches.len() == 1, "Require one exact inventory match");
    let (host, stamp) = &matches[0];
    let (key, digest) = agent::new_key();
    let script = payload(host, key, &origin()?)?;
    stage(&c, host, &digest, "local-admin", stamp, true)?;
    std::io::stdout().lock().write_all(script.as_bytes())?;
    Ok(())
}

pub async fn list(State(st): State<AppState>, _: UnlockedAuth) -> AppResult<Json<Value>> {
    let hosts=st.db.with_conn(|c|{
        let mut q=c.prepare("SELECT h.id,h.name,h.hostname,h.port,h.updated_at,k.fingerprint,a.version,coalesce(a.last_seen,0),
           a.host_id IS NOT NULL,j.status,j.report,j.id,j.finished,
           coalesce(unixepoch()-a.last_seen BETWEEN 0 AND 3*max(20,coalesce(p.interval_secs,15)),0)
           FROM hosts h LEFT JOIN known_hosts k ON k.hostname=h.hostname AND k.port=h.port
           LEFT JOIN agents a ON a.host_id=h.id
           LEFT JOIN monitor_host_policy p ON p.host_id=h.id
           LEFT JOIN jobs j ON j.id=(SELECT max(id) FROM jobs WHERE target=h.id AND kind='agent.deploy')
           ORDER BY h.name COLLATE NOCASE")?;
        let rows=q.query_map([],|r| Ok(json!({
           "id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"hostname":r.get::<_,String>(2)?,"port":r.get::<_,u16>(3)?,
           "stamp":r.get::<_,String>(4)?,"fingerprint":r.get::<_,Option<String>>(5)?,
           "version":r.get::<_,Option<String>>(6)?,"last_seen":r.get::<_,i64>(7)?,
           "registered":r.get::<_,bool>(8)?,"status":r.get::<_,Option<String>>(9)?,
           "message":r.get::<_,Option<String>>(10)?,"job":r.get::<_,Option<i64>>(11)?,
           "finished":r.get::<_,Option<i64>>(12)?,"live":r.get::<_,bool>(13)?
        })))?.collect::<Result<Vec<_>,_>>()?;
        Ok(rows)
    }).await?;
    Ok(Json(
        json!({"hosts":hosts,"origin":origin().ok(),"version":env!("CARGO_PKG_VERSION")}),
    ))
}

pub(super) async fn start(
    st: AppState,
    auth: UnlockedAuth,
    id: String,
    req: &Value,
) -> AppResult<Json<Value>> {
    let url = origin()?;
    let h = st
        .db
        .get_host(id.clone())
        .await?
        .ok_or_else(|| AppError::NotFound("Unknown host".into()))?;
    let known = st
        .db
        .get_known_host(h.hostname.clone(), h.port)
        .await?
        .ok_or_else(|| AppError::Conflict("请先通过终端连接并确认 SSH 主机指纹".into()))?;
    if req["stamp"] != h.updated_at
        || req["fingerprint"] != known.fingerprint
        || req["confirm"] != h.name
    {
        return Err(AppError::Conflict("请刷新并核对部署主机和指纹".into()));
    }
    let (key, digest) = agent::new_key();
    let script = payload(&id, key, &url)?;
    let actor = auth.session.identity.username.clone();
    let (host, stamp) = (id.clone(), h.updated_at.clone());
    let first_only = req["replace"] != true;
    let job = st
        .db
        .with_conn(move |c| stage(c, &host, &digest, &actor, &stamp, first_only))
        .await?;
    tokio::spawn(async move {
        let pool = SshPool::new();
        let deploy = async {
            let ssh = pool.get_or_connect(&id, &st.db, &st.vault).await?;
            if ssh.fingerprint != known.fingerprint
                || ssh.hostname != h.hostname
                || ssh.port != h.port
                || !auth.session.identity.unlocked(&st).await
                || st.db.get_session(auth.session.token_hash).await?.is_none()
            {
                return Err(AppError::Conflict("目标或授权已变更".into()));
            }
            let valid = st
                .db
                .with_conn(move |c| {
                    Ok(c.query_row(
                "SELECT EXISTS(SELECT 1 FROM agent_installs i JOIN hosts h ON h.id=i.host_id
                 JOIN known_hosts k ON k.hostname=h.hostname AND k.port=h.port
                 WHERE i.job=? AND h.updated_at=? AND k.fingerprint=? AND i.expires>unixepoch())",
                params![job,h.updated_at,known.fingerprint],|r|r.get::<_,bool>(0))?)
                })
                .await?;
            if !valid {
                return Err(AppError::Conflict("部署已取消".into()));
            }
            let (mut channel, _lease) = ssh.open_exec_stream(COMMAND).await?;
            let fail = || AppError::Ssh("Installer input closed".into());
            channel.data(script.as_bytes()).await.map_err(|_| fail())?;
            channel.eof().await.map_err(|_| fail())?;
            let mut code = None;
            let mut reply = Vec::new();
            while let Some(msg) = channel.wait().await {
                match msg {
                    russh::ChannelMsg::Data { data } if reply.len() + data.len() <= 2048 => {
                        reply.extend_from_slice(&data)
                    }
                    russh::ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                    _ => {}
                }
            }
            let ok = code == Some(0)
                && String::from_utf8_lossy(&reply)
                    .lines()
                    .any(|l| matches!(l, "OPSLINK_AGENT_OK systemd" | "OPSLINK_AGENT_OK launchd"));
            Ok::<bool, AppError>(ok)
        };
        let result = tokio::time::timeout(Duration::from_secs(120), deploy).await;
        pool.disconnect_all().await;
        // Lost acknowledgements can follow a successful installation. Allow
        // the staged token to prove itself until expiry in that case.
        let report = match result {
            Ok(Ok(true)) => return,
            Ok(Ok(false)) => {
                "安装失败，请检查 Python 3、HTTPS 回连和 Linux 服务权限或 macOS 桌面登录状态"
            }
            Ok(Err(AppError::Conflict(_) | AppError::VaultLocked)) => {
                "主机身份或会话变化，部署已停止"
            }
            Ok(Err(_)) => "SSH 连接失败，请核对指纹、凭据和连接权限",
            Err(_) => return,
        };
        let _=st.db.with_conn(move|c|{
            let tx=c.unchecked_transaction()?;
            tx.execute("DELETE FROM agent_installs WHERE job=?",[job])?;
            tx.execute("UPDATE jobs SET finished=unixepoch(),status='failed',report=? WHERE id=? AND status='running'",params![report,job])?;
            tx.commit()?; Ok(())
        }).await;
    });
    Ok(Json(json!({"job":job,"status":"running"})))
}
