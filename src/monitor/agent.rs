use super::collector::MONITOR_SAMPLE_SCRIPT;
use crate::{
    db::Database,
    error::{AppError, AppResult},
    security::{auth::UnlockedAuth, identity::denied},
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use rand::Rng;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

pub async fn download(_: UnlockedAuth) -> AppResult<([(&'static str, &'static str); 2], String)> {
    Ok((
        [
            ("content-type", "application/octet-stream"),
            (
                "content-disposition",
                "attachment; filename=opslink-agent.py",
            ),
        ],
        source()?,
    ))
}
pub(super) fn source() -> AppResult<String> {
    Ok(include_str!("opslink_agent.py")
        .replace("__OPSLINK_VERSION__", env!("CARGO_PKG_VERSION"))
        .replace(
            "__OPSLINK_SAMPLE__",
            &serde_json::to_string(MONITOR_SAMPLE_SCRIPT)?,
        ))
}
pub(super) fn new_key() -> (String, String) {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let key = data_encoding::BASE32_NOPAD.encode(&bytes);
    let digest = blake3::hash(key.as_bytes()).to_hex().to_string();
    (key, digest)
}
pub async fn configured(db: &Database, id: &str) -> AppResult<bool> {
    let id = id.to_string();
    db.with_conn(move |c| {
        Ok(c.query_row(
            "SELECT EXISTS(SELECT 1 FROM agents WHERE host_id=? AND last_seen IS NOT NULL)",
            [id],
            |r| r.get(0),
        )?)
    })
    .await
}
pub async fn manage(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(host): Path<String>,
    Json(req): Json<Value>,
) -> AppResult<Json<Value>> {
    if st.db.get_host(host.clone()).await?.is_none() {
        return Err(AppError::NotFound("Unknown host".into()));
    }
    let issue = match req["action"].as_str() {
        Some("deploy") => return super::install::start(st, auth, host, &req).await,
        Some("issue") => true,
        Some("revoke") => false,
        _ => return Err(AppError::BadRequest("Invalid action".into())),
    };
    let (key, digest) = new_key();
    let id = host.clone();
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        if issue && tx.query_row("SELECT EXISTS(SELECT 1 FROM agent_installs WHERE host_id=? AND expires>unixepoch())",[&host],|r|r.get::<_,bool>(0))? {
            return Err(AppError::Conflict("An installation is in progress".into()))
        }
        tx.execute("UPDATE jobs SET status='cancelled',finished=unixepoch() WHERE id IN (SELECT job FROM agent_installs WHERE host_id=?)",[&host])?;
        tx.execute("DELETE FROM agent_installs WHERE host_id=?",[&host])?;
        if issue{tx.execute("INSERT OR REPLACE INTO agents(host_id,digest) VALUES(?,?)",params![host,digest])?;}else{tx.execute("DELETE FROM agents WHERE host_id=?",[&host])?;}
        tx.execute("INSERT INTO jobs(kind,target,actor,status,finished) VALUES(?,?,?,'success',unixepoch())",params![if issue{"agent.issue"}else{"agent.revoke"},host,auth.session.identity.username])?;
        tx.commit()?;Ok(())
    }).await?;
    st.monitor.clear_host_state(&id).await;
    Ok(Json(if issue {
        json!({"token":key})
    } else {
        json!({"revoked":true})
    }))
}
#[derive(Deserialize)]
pub struct Push {
    sample: String,
    version: String,
    #[serde(default)]
    probe: bool,
    collection_ms: Option<u64>,
}

/// Recheck authorization and advance the heartbeat in the same transaction
/// as the sample. Revocation or a failed write must not mark a host healthy.
pub(crate) struct Receipt {
    pub(super) digest: String,
    pub(super) version: String,
}
impl Receipt {
    pub(crate) fn commit(self, tx: &rusqlite::Transaction<'_>, host: &str) -> AppResult<()> {
        let job:Option<i64> = tx.query_row("DELETE FROM agent_installs WHERE host_id=? AND digest=? AND expires>unixepoch() RETURNING job",
            params![host,self.digest],|r|r.get(0)).optional()?;
        if let Some(job)=job {
            tx.execute("INSERT INTO agents(host_id,digest,version,last_seen) VALUES(?,?,?,unixepoch())
                ON CONFLICT(host_id) DO UPDATE SET digest=excluded.digest,version=excluded.version,last_seen=excluded.last_seen,created=unixepoch()",
                params![host,self.digest,self.version])?;
            tx.execute("UPDATE jobs SET status='success',finished=unixepoch(),report='Agent 已接管，首份采样已写入' WHERE id=?",[job])?;
        } else if tx.execute("UPDATE agents SET version=?,last_seen=unixepoch() WHERE host_id=? AND digest=? AND (last_seen IS NULL OR unixepoch()-last_seen>=3)",
            params![self.version,host,self.digest])?!=1 {
            return Err(denied())
        }
        Ok(())
    }
}

pub async fn push(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(data): Json<Push>,
) -> AppResult<(HeaderMap, StatusCode)> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|s| s.len() == 52)
        .ok_or_else(denied)?;
    let digest = blake3::hash(token.as_bytes()).to_hex().to_string();
    if data.version.len() > 24
        || data.sample.len() > 1048576
        || !data.sample.starts_with("===AEGIS_OS===")
        || !data.sample.contains("===AEGIS_MEM===")
        || !data.sample.contains("MemTotal:")
    {
        return Err(AppError::BadRequest("Invalid host metrics".into()));
    }
    let hash = digest.clone();
    let id=st.db.with_conn(move|c|{
        c.query_row("SELECT host_id FROM agents WHERE digest=?1 AND (last_seen IS NULL OR unixepoch()-last_seen>=3)
          UNION ALL SELECT host_id FROM agent_installs WHERE digest=?1 AND expires>unixepoch() LIMIT 1",
          [hash],|r|r.get::<_,String>(0)).optional()?.ok_or_else(denied)
    }).await?;
    if data.probe {
        // A successful probe permits replacing a running agent. Apply the
        // same acceptance checks without storing a sample or a heartbeat.
        let (sample, _) = super::collector::parse_sample_output(
            &id,
            &data.sample,
            None,
            chrono::Utc::now().to_rfc3339(),
            std::time::Instant::now(),
        );
        if !sample.valid_memory() {
            return Err(AppError::BadRequest("Missing host memory reading".into()));
        }
    } else {
        st.monitor
            .ingest(
                &st.db,
                &id,
                &data.sample,
                data.collection_ms.filter(|v| *v <= 60_000),
                Receipt {
                    digest,
                    version: data.version,
                },
            )
            .await?;
    }
    let mut headers = HeaderMap::new();
    if let Some(interval) = super::policy::one(&st.db, &id)
        .await?
        .overrides
        .interval_secs
    {
        headers.insert("x-opslink-interval", interval.into());
    }
    Ok((headers, StatusCode::NO_CONTENT))
}
