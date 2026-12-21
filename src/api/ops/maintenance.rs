//! Event-driven triage. No shell, tool calls, host credentials or model-selected targets.
use super::*;
use rusqlite::Connection;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Mode {
    #[default]
    Off,
    Local,
    Ai,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Watch {
    mode: Mode,
    critical_only: bool,
    cooldown_minutes: u16,
    max_daily: u16,
}
impl Default for Watch {
    fn default() -> Self {
        Self {
            mode: Mode::Off,
            critical_only: true,
            cooldown_minutes: 30,
            max_daily: 8,
        }
    }
}
fn load(c: &Connection) -> AppResult<Watch> {
    let saved: Option<String> = c
        .query_row(
            "SELECT value FROM settings WHERE key='watch_policy'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(match saved {
        Some(s) => serde_json::from_str(&s)?,
        None => Watch::default(),
    })
}
fn today(c: &Connection) -> rusqlite::Result<u16> {
    c.query_row("SELECT count(*) FROM jobs WHERE kind='maintenance' AND started>=unixepoch('now','start of day')", [], |r| r.get(0))
}
fn last(c: &Connection) -> rusqlite::Result<Option<i64>> {
    c.query_row(
        "SELECT max(started) FROM jobs WHERE kind='maintenance'",
        [],
        |r| r.get(0),
    )
}
pub(super) async fn state(State(st): State<AppState>, _: UnlockedAuth) -> AppResult<Json<Value>> {
    let duration = policy(&st.db).await?.duration;
    st.db.with_conn(move |c| {
        let watch=load(c)?;
        let next=last(c)?.map(|s|s+i64::from(watch.cooldown_minutes)*60);
        let recent=c.prepare("SELECT id,status,started,report,kind FROM jobs WHERE kind IN ('maintenance','maintenance.recovered') ORDER BY id DESC LIMIT 5")?
            .query_map([],|r|Ok(json!({"id":r.get::<_,i64>(0)?,"status":r.get::<_,String>(1)?,"started":r.get::<_,i64>(2)?,"report":r.get::<_,String>(3)?,"kind":r.get::<_,String>(4)?})))?
            .collect::<Result<Vec<_>,_>>()?;
        let open=c.prepare("SELECT i.id,i.host_id,h.name,i.severity,i.message,i.started_at,i.last_seen,m.job FROM monitor_incidents i JOIN hosts h ON h.id=i.host_id LEFT JOIN maintenance_claims m ON m.incident=i.id AND m.severity=i.severity WHERE i.resolved_at IS NULL ORDER BY i.severity='critical' DESC, i.last_seen DESC LIMIT 100")?
            .query_map([],|r|Ok(json!({"id":r.get::<_,i64>(0)?,"host_id":r.get::<_,String>(1)?,"host_name":r.get::<_,String>(2)?,"severity":r.get::<_,String>(3)?,"message":r.get::<_,String>(4)?,"started":r.get::<_,String>(5)?,"seen":r.get::<_,String>(6)?,"job":r.get::<_,Option<i64>>(7)?})))?
            .collect::<Result<Vec<_>,_>>()?;
        Ok(Json(json!({"policy":watch,"duration":duration,"today":today(c)?,"cooldown_until":next,"recent":recent,"open":open})))
    }).await
}
pub(super) async fn save(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(w): Json<Watch>,
) -> AppResult<Json<Value>> {
    if !(5..=1440).contains(&w.cooldown_minutes) || !(1..=96).contains(&w.max_daily) {
        return Err(AppError::BadRequest(
            "Cooldown 5–1440 minutes, limit 1–96 batches/day".into(),
        ));
    }
    st.db.with_conn(move |c| {
        let tx=c.unchecked_transaction()?;
        let value=serde_json::to_string(&w)?;
        tx.execute("INSERT OR REPLACE INTO settings VALUES('watch_policy',?)",[&value])?;
        tx.execute("INSERT INTO jobs(kind,target,actor,status,finished,report) VALUES('maintenance.policy','OpsLink',?,'success',unixepoch(),?)",params![auth.session.identity.username,value])?;
        tx.commit()?;
        Ok(Json(json!({"saved":true})))
    }).await
}
pub(super) type Triggers = std::collections::HashMap<String, Vec<String>>;

// Never pass mount paths, hostnames, container names or incident messages to an LLM.
fn trigger_hint(metric: &str, severity: &str) -> String {
    let hint = match metric.split_whitespace().next() {
        Some("CPU") => "CPU · 核对负载与高占用进程",
        Some("RAM") => "RAM · 检查内存增长与 OOM 记录",
        Some("Disk") => "Disk · 检查容量、inode 与日志增长",
        Some("Docker") => "Docker · 检查容器健康探针、重启次数与近期日志",
        Some("Temperature") => "温度 · 核对传感器与散热状态",
        Some("SSH") => "SSH · 检查采集连接与 Agent 心跳",
        _ => "其他 · 核对原始告警",
    };
    let level = if severity == "critical" {
        "严重"
    } else {
        "警告"
    };
    format!("{level}告警触发 · {hint}")
}

struct Batch {
    job: i64,
    hosts: Triggers,
    evidence: String,
    watch: Watch,
}

// A complete claim is committed before calling any provider. A retry after a crash
// must never send the same incident to a paid model a second time.
fn claim(c: &Connection, duration: i64, freshness: i64) -> AppResult<Option<Batch>> {
    let w = load(c)?;
    if w.mode == Mode::Off {
        return Ok(None);
    }
    let tx = c.unchecked_transaction()?;
    let now = Utc::now().timestamp();
    if today(&tx)? >= w.max_daily
        || last(&tx)?.is_some_and(|s| s + i64::from(w.cooldown_minutes) * 60 > now)
    {
        return Ok(None);
    }
    let rows=tx.prepare("SELECT i.id,i.severity,i.host_id,h.name,i.message,i.last_seen,i.metric
        FROM monitor_incidents i JOIN hosts h ON h.id=i.host_id
        LEFT JOIN monitor_host_policy p ON p.host_id=i.host_id
        WHERE coalesce(p.mute_until,0)<=?4 AND i.resolved_at IS NULL AND (?1=0 OR i.severity='critical')
          AND unixepoch(i.last_seen)-unixepoch(i.started_at)>=coalesce(p.duration,?2)
          AND unixepoch(i.last_seen) BETWEEN coalesce(?4-max(60,3*p.interval_secs),?3) AND ?4
          AND NOT EXISTS(SELECT 1 FROM maintenance_claims m WHERE m.incident=i.id AND m.severity=i.severity)
        ORDER BY i.severity='critical' DESC,i.started_at,i.id LIMIT 12")?
        .query_map(params![w.critical_only,duration,now-freshness,now],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?)))?
        .collect::<Result<Vec<_>,_>>()?;
    if rows.is_empty() {
        return Ok(None);
    }
    tx.execute(
        "INSERT INTO jobs(kind,target,actor) VALUES('maintenance','OpsLink','watch')",
        [],
    )?;
    let job = tx.last_insert_rowid();
    let mut hosts = Triggers::new();
    let mut evidence = String::new();
    for (id, severity, host, name, message, seen, metric) in rows {
        tx.execute(
            "INSERT INTO maintenance_claims(incident,severity,job) VALUES(?,?,?)",
            params![id, severity, job],
        )?;
        let hint = trigger_hint(&metric, &severity);
        let hints = hosts.entry(host).or_default();
        if !hints.contains(&hint) {
            hints.push(hint);
        }
        evidence += &format!("#{id} · {name} · {severity} · {message} · {seen}\n");
    }
    tx.execute(
        "UPDATE jobs SET report=? WHERE id=?",
        params![evidence, job],
    )?;
    tx.commit()?;
    Ok(Some(Batch {
        job,
        hosts,
        evidence,
        watch: w,
    }))
}
fn recoveries(c: &Connection) -> AppResult<()> {
    let rows=c.prepare("SELECT DISTINCT i.id,h.name,i.metric,i.resolved_at FROM maintenance_claims m JOIN monitor_incidents i ON m.incident=i.id JOIN hosts h ON h.id=i.host_id WHERE m.recovered IS NULL AND i.resolved_at IS NOT NULL LIMIT 100")?
        .query_map([], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?)))?.collect::<Result<Vec<_>,_>>()?;
    if rows.is_empty() {
        return Ok(());
    }
    let tx = c.unchecked_transaction()?;
    for (id, name, metric, time) in rows {
        if tx.execute("UPDATE maintenance_claims SET recovered=unixepoch() WHERE incident=? AND recovered IS NULL",[id])? > 0 {
            tx.execute("INSERT INTO jobs(kind,target,actor,finished,status,report) VALUES('maintenance.recovered',?,'watch',unixepoch(),'success',?)",params![name,format!("#{id} · {name} · {metric} · 监控告警已恢复 · {time}")])?;
        }
    }
    tx.commit()?;
    Ok(())
}
async fn tick(st: &AppState) -> AppResult<()> {
    st.db.with_conn(recoveries).await?;
    let Ok(_guard) = st.jobs.inspection.try_lock() else {
        return Ok(());
    };
    let fresh = (st.config.monitor_bg_interval_secs as i64 * 3).max(90);
    let duration = policy(&st.db).await?.duration;
    let Some(batch) = st.db.with_conn(move |c| claim(c, duration, fresh)).await? else {
        return Ok(());
    };
    let allow_ai = batch.watch.mode == Mode::Ai && st.db.with_conn(load).await? == batch.watch;
    let inspection = tokio::time::timeout(
        Duration::from_secs(120),
        inspect(st, Some(&batch.hosts), allow_ai),
    )
    .await;
    let (ok, body) = match inspection {
        Ok(Ok(body)) => (true, body),
        Ok(Err(AppError::Upstream(reason))) => (false, reason),
        Ok(Err(err)) => (false, err.code().to_string()),
        Err(_) => (false, "巡检超时，保留告警记录".into()),
    };
    finish(st, batch.job, ok, format!("{}\n{body}", batch.evidence)).await
}
pub(super) async fn reconcile(db: &Database) -> AppResult<()> {
    db.with_conn(|c| {
        c.execute("UPDATE jobs SET status='failed', finished=unixepoch(), report=report||char(10)||'服务重启，巡检中断。请手动复核。' WHERE kind IN ('maintenance','inspection') AND status='running'",[])?;
        Ok(())
    }).await
}
pub(super) fn spawn(st: AppState) {
    tokio::spawn(async move {
        loop {
            if let Err(err) = tick(&st).await {
                tracing::warn!(code = err.code(), "maintenance check failed");
            }
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    fn prepare(c: &Connection) -> AppResult<()> {
        c.execute_batch("INSERT INTO hosts(id,name,hostname,username,auth_type,created_at,updated_at) VALUES ('h1','edge','localhost','dev','password','1','1'),('h2','unused','localhost','dev','password','1','1');
        INSERT INTO monitor_incidents(id,host_id,metric,severity,message,started_at,last_seen) VALUES
        (1,'h1','CPU','warning','CPU 83%',datetime('now','-90 seconds'),datetime('now')),
        (2,'h1','RAM','critical','RAM 98%',datetime('now','-5 seconds'),datetime('now')),
        (3,'h2','SSH','critical','stale',datetime('now','-1 hour'),datetime('now','-30 minutes'));")?;
        Ok(())
    }
    fn enable(c: &Connection, critical_only: bool, max_daily: u16) -> AppResult<()> {
        let w = Watch {
            mode: Mode::Local,
            critical_only,
            max_daily,
            ..Default::default()
        };
        c.execute(
            "INSERT OR REPLACE INTO settings VALUES('watch_policy',?)",
            [serde_json::to_string(&w)?],
        )?;
        Ok(())
    }
    #[tokio::test]
    async fn duration_freshness_cooldown_escalation_and_recovery() -> AppResult<()> {
        let db = Database::open_in_memory()?;
        db.with_conn(|c| {
            prepare(c)?;
            assert!(claim(c, 60, 90)?.is_none());
            enable(c, true, 2)?;
            assert!(claim(c, 60, 90)?.is_none());
            enable(c, false, 2)?;
            let batch = claim(c, 60, 90)?.unwrap();
            assert_eq!(batch.hosts.len(), 1);
            assert_eq!(batch.hosts["h1"], vec![trigger_hint("CPU", "warning")]);
            assert!(!trigger_hint("Disk /private/path", "critical").contains("/private"));
            assert!(!trigger_hint("Docker customer-secret", "warning").contains("customer"));
            assert!(batch.evidence.contains("CPU") && !batch.evidence.contains("RAM"));
            c.execute(
                "UPDATE monitor_incidents SET severity='critical' WHERE id=1",
                [],
            )?;
            assert!(claim(c, 60, 90)?.is_none());
            c.execute("UPDATE jobs SET started=unixepoch()-1900", [])?;
            assert!(claim(c, 60, 90)?.is_some());
            c.execute(
                "UPDATE monitor_incidents SET resolved_at=datetime('now') WHERE id=1",
                [],
            )?;
            recoveries(c)?;
            recoveries(c)?;
            assert_eq!(
                c.query_row(
                    "SELECT count(*) FROM jobs WHERE kind='maintenance.recovered'",
                    [],
                    |r| r.get::<_, i64>(0)
                )?,
                1
            );
            c.execute(
                "UPDATE jobs SET started=unixepoch() WHERE kind='maintenance'",
                [],
            )?;
            assert_eq!(today(c)?, 2);
            Ok(())
        })
        .await
    }
    #[tokio::test]
    async fn crash_does_not_replay_and_local_mode_is_scoped() -> AppResult<()> {
        let db = Database::open_in_memory()?;
        db.with_conn(|c| {
            prepare(c)?;
            enable(c, false, 8)?;
            claim(c, 60, 90)?.unwrap();
            Ok(())
        })
        .await?;
        reconcile(&db).await?;
        db.with_conn(|c| {
            assert_eq!(
                c.query_row(
                    "SELECT status FROM jobs WHERE kind='maintenance'",
                    [],
                    |r| r.get::<_, String>(0)
                )?,
                "failed"
            );
            c.execute("UPDATE jobs SET started=unixepoch()-3600", [])?;
            assert!(claim(c, 60, 90)?.is_none());
            c.execute(
                "UPDATE monitor_incidents SET started_at=datetime('now','-120 seconds') WHERE id=2",
                [],
            )?;
            Ok(())
        })
        .await?;
        let st = AppState::new(crate::config::Config::from_env(), db);
        tick(&st).await?;
        st.db
            .with_conn(|c| {
                let report: String = c.query_row(
                    "SELECT report FROM jobs WHERE status='success' AND kind='maintenance'",
                    [],
                    |r| r.get(0),
                )?;
                assert!(
                    report.contains("edge")
                        && report.contains("未请求模型")
                        && report.contains("严重告警触发 · RAM")
                        && !report.contains("unused")
                );
                Ok(())
            })
            .await
    }
}
