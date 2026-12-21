//! Outbound monitoring enrollment. Only panel-generated single-use credentials can enroll a new container.
use super::agent;
use crate::{
    config,
    error::{AppError, AppResult},
    security::auth::UnlockedAuth,
    state::AppState,
};
use axum::{Json, extract::State};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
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
         SELECT 'agent.deploy',id,?1,'等待容器首份采样' FROM hosts WHERE id=?2 AND updated_at=?3
           AND NOT EXISTS(SELECT 1 FROM agent_installs WHERE host_id=?2)
           AND (?4=0 OR NOT EXISTS(SELECT 1 FROM agents WHERE host_id=?2))
         RETURNING id",params![actor,host,stamp,first_only],|r|r.get(0)).optional()?
         .ok_or_else(||AppError::Conflict("主机已变更、已注册或正在部署，请刷新后确认".into()))?;
    tx.execute(
        "INSERT INTO agent_installs(host_id,digest,job,expires) VALUES(?,?,?,unixepoch()+900)",
        params![host, digest, job],
    )?;
    tx.commit()?;
    Ok(job)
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
    if req["stamp"] != h.updated_at
        || req["confirm"] != h.name
        || !(req["docker"].is_boolean() || req["docker"].is_null())
    {
        return Err(AppError::Conflict("请刷新并核对主机和部署选项".into()));
    }
    let (registration, digest) = agent::new_key();
    let actor = auth.session.identity.username.clone();
    let first_only = req["replace"] != true;
    let (job, expires) = st.db.with_conn(move |c| {
        let job=stage(c,&id,&format!("panel:{digest}"),&actor,&h.updated_at,first_only)?;
        let expires:i64=c.query_row("SELECT expires FROM agent_installs WHERE job=?",[job], |row|row.get(0))?;
        Ok((job,expires))
    }).await?;
    let docker = req["docker"].as_bool().unwrap_or(true);
    let render=|template:&str,extra:&str| template.replace("__VERSION__",env!("CARGO_PKG_VERSION"))
        .replace("__ID__",&job.to_string()).replace("__REG__",&registration)
        .replace("__URL__",&url).replace("__DOCKER__",if docker {extra} else {""});
    let run=render(include_str!("../../agent/docker-run.txt"),
        r#"--group-add "$(stat -c %g /var/run/docker.sock)" --mount type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock,readonly "#);
    let compose=render(include_str!("../../agent/docker-compose.yml"),
        "      - type: bind\n        source: /var/run/docker.sock\n        target: /var/run/docker.sock\n        read_only: true\n        bind:\n          create_host_path: false\n    group_add: [\"\x24{OPSLINK_DOCKER_GID:?Set Docker socket group ID}\"]");
    Ok(Json(json!({"run":run,"compose":compose,"job":job,"status":"running","expires":expires})))
}
