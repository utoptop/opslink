//! Per-host overrides inherit the fleet policy. No credentials are touched here.
use crate::{
    api::ops::Policy,
    db::Database,
    error::{AppError, AppResult},
    security::auth::{AuthSession, UnlockedAuth},
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, State},
};
use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Overrides {
    pub interval_secs: Option<u64>,
    pub cpu: Option<u8>,
    pub ram: Option<u8>,
    pub disk: Option<u8>,
    pub duration: Option<i64>,
    pub mute_until: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Settings {
    pub overrides: Overrides,
    pub agent_version: Option<String>,
    pub heartbeat: Option<i64>,
    pub collector: bool,
    pub grant_locked: Option<bool>,
}
impl Settings {
    pub fn interval(&self, base: u64) -> u64 {
        self.overrides
            .interval_secs
            .unwrap_or(if self.heartbeat.is_some() { 15 } else { base })
    }
    pub fn ttl(&self, base: u64) -> u64 {
        let interval = self.interval(base);
        if self.heartbeat.is_some() {
            3 * interval.max(20)
        } else {
            3 * interval
        }
    }
    pub fn policy(&self, base: &Policy) -> Policy {
        let p = &self.overrides;
        Policy {
            cpu: p.cpu.unwrap_or(base.cpu),
            ram: p.ram.unwrap_or(base.ram),
            disk: p.disk.unwrap_or(base.disk),
            duration: p.duration.unwrap_or(base.duration),
            mute_until: p.mute_until.unwrap_or(0).max(base.mute_until),
            ..base.clone()
        }
    }
}

pub(crate) async fn load(
    db: &Database,
    host: Option<&str>,
) -> AppResult<HashMap<String, Settings>> {
    let host = host.map(str::to_owned);
    db.with_conn(move|c|{
        let mut stmt=c.prepare_cached(
            "SELECT h.id, p.interval_secs,p.cpu,p.ram,p.disk,p.duration,p.mute_until,a.version,a.last_seen,
                   EXISTS(SELECT 1 FROM collectors c WHERE c.host_id=h.id), mg.locked
            FROM hosts h LEFT JOIN monitor_host_policy p ON p.host_id=h.id
            LEFT JOIN agents a ON a.host_id=h.id LEFT JOIN monitor_ssh_grants mg ON mg.host_id=h.id
            WHERE ?1 IS NULL OR h.id=?1")?;
        Ok(stmt.query_map([host],|r|Ok((r.get(0)?,Settings{
            overrides:Overrides{interval_secs:r.get(1)?,cpu:r.get(2)?,ram:r.get(3)?,disk:r.get(4)?,duration:r.get(5)?,mute_until:r.get(6)?},
            agent_version:r.get(7)?,heartbeat:r.get(8)?,
            collector:r.get(9)?,grant_locked:r.get(10)?,
        })))?.collect::<rusqlite::Result<_>>()?)
    }).await
}

pub(crate) async fn one(db: &Database, id: &str) -> AppResult<Settings> {
    load(db, Some(id))
        .await?
        .remove(id)
        .ok_or_else(|| AppError::NotFound("Host".into()))
}
async fn response(st: &AppState, id: &str) -> AppResult<Json<Value>> {
    let cfg = one(&st.db, id).await?;
    let p = cfg.policy(&crate::api::ops::policy(&st.db).await?);
    Ok(Json(json!({"overrides":cfg.overrides,"effective":{
        "interval_secs":cfg.interval(st.config.monitor_bg_interval_secs),
        "cpu":p.cpu,"ram":p.ram,"disk":p.disk,"duration":p.duration,"mute_until":p.mute_until},
        "agent":cfg.heartbeat.is_some(),"agent_version":cfg.agent_version})))
}
pub async fn get(
    State(st): State<AppState>,
    auth: AuthSession,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.identity.admin()?;
    response(&st, &id).await
}
pub async fn save(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(p): Json<Overrides>,
) -> AppResult<Json<Value>> {
    if p.interval_secs.is_some_and(|v| !(10..=300).contains(&v))
        || [p.cpu, p.ram, p.disk]
            .into_iter()
            .flatten()
            .any(|v| !(1..=100).contains(&v))
        || p.duration.is_some_and(|v| !(0..=86400).contains(&v))
        || p.mute_until
            .is_some_and(|v| !(0..=Utc::now().timestamp() + 2592000).contains(&v))
    {
        return Err(AppError::BadRequest("Invalid host monitor policy".into()));
    }
    let host = id.clone();
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        if tx.query_row("SELECT 1 FROM hosts WHERE id=?", [&host], |_|Ok(())).optional()?.is_none() {
            return Err(AppError::NotFound("Host".into()));
        }
        tx.execute("INSERT INTO monitor_host_policy(host_id,interval_secs,cpu,ram,disk,duration,mute_until)
            VALUES(?,?,?,?,?,?,?) ON CONFLICT(host_id) DO UPDATE SET
            interval_secs=excluded.interval_secs,cpu=excluded.cpu,ram=excluded.ram,disk=excluded.disk,
            duration=excluded.duration,mute_until=excluded.mute_until",
            params![host,p.interval_secs,p.cpu,p.ram,p.disk,p.duration,p.mute_until])?;
        tx.execute("INSERT INTO jobs(kind,target,actor,finished,status,report) VALUES('monitor.policy',?,?,unixepoch(),'success',?)",
            params![host,auth.session.identity.username,serde_json::to_string(&p)?])?;
        tx.commit()?;
        Ok(())
    }).await?;
    response(&st, &id).await
}
