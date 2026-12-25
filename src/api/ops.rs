mod maintenance;
use crate::{
    ai::providers::*,
    db::{Database, models::ProviderType},
    error::{AppError, AppResult},
    security::{
        auth::{AuthSession, UnlockedAuth},
        identity::env,
    },
    state::AppState,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::{get, post},
};
use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::sync::Mutex;

#[derive(Default)]
pub struct Jobs {
    inspection: Arc<Mutex<()>>,
    backup: Arc<Mutex<()>>,
    compose: std::sync::Mutex<std::collections::HashMap<String, std::sync::Weak<Mutex<()>>>>,
}

impl Jobs {
    // Hold the map only while looking up the gate. Idle hosts are forgotten.
    pub(super) fn compose_lock(&self, host: &str) -> AppResult<tokio::sync::OwnedMutexGuard<()>> {
        let mut gates = self.compose.lock().unwrap_or_else(|e| e.into_inner());
        gates.retain(|_, gate| gate.strong_count() > 0);
        let gate = gates.entry(host.to_owned()).or_default();
        let mutex = gate.upgrade().unwrap_or_else(|| {
            let value = Arc::new(Mutex::new(()));
            *gate = Arc::downgrade(&value);
            value
        });
        mutex.try_lock_owned().map_err(|_| AppError::Conflict("Compose busy on this host".into()))
    }
}
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/ops/status", get(status))
        .route(
            "/ops/maintenance",
            get(maintenance::state).put(maintenance::save),
        )
        .route("/ops/history", get(history))
        .route("/ops/replay/{host}", get(replay))
        .route("/ops/metrics/{host}", get(metrics))
        .route("/ops/settings", get(settings).put(save))
        .route("/ops/run/{kind}", post(manual))
        .route("/ops/reviews", get(reviews).post(review))
        .route("/ops/runbooks", get(books).post(write_book))
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Policy {
    pub cpu: u8,
    pub ram: u8,
    pub disk: u8,
    pub duration: i64,
    pub mute_until: i64,
    pub inspection: i64,
    pub backup: i64,
    pub dual: bool,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            cpu: 80,
            ram: 82,
            disk: 85,
            duration: 60,
            mute_until: 0,
            inspection: 0,
            backup: 0,
            dual: false,
        }
    }
}
pub async fn policy(db: &Database) -> AppResult<Policy> {
    db.with_conn(|c| {
        let data = c
            .query_row("SELECT value FROM settings WHERE key='policy'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?;
        Ok(match data {
            Some(s) => serde_json::from_str(&s)?,
            None => Policy::default(),
        })
    })
    .await
}
async fn settings(State(st): State<AppState>, _: UnlockedAuth) -> AppResult<Json<Value>> {
    Ok(Json(
        json!({"policy":policy(&st.db).await?,"channels":channels().iter().map(|(k,_)|k).collect::<Vec<_>>(),"background_ai":env("OPSLINK_INSPECT_KEY").is_some(),"encrypted_backup":env("OPSLINK_BACKUP_KEY").is_some()}),
    ))
}
async fn save(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(p): Json<Policy>,
) -> AppResult<Json<Value>> {
    if [p.cpu, p.ram, p.disk]
        .iter()
        .any(|v| !(1..=100).contains(v))
        || !(0..=86400).contains(&p.duration)
        || !(p.inspection == 0 || (5..=43200).contains(&p.inspection))
        || !(p.backup == 0 || (60..=43200).contains(&p.backup))
    {
        return Err(AppError::BadRequest("Invalid threshold or interval".into()));
    }
    if p.backup > 0 {
        crate::backup::key()?;
    }
    let data = serde_json::to_string(&p)?;
    st.db.with_conn(move|c|{
    let tx=c.unchecked_transaction()?;
    if p.dual && !tx.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE role='approver' AND disabled=0)",[],|r|r.get::<_,bool>(0))?{return Err(AppError::BadRequest("Create an approver first".into()))}
    tx.execute("INSERT OR REPLACE INTO settings VALUES('policy',?)",[data])?;
    tx.execute("INSERT INTO jobs(kind,target,actor,finished,status) VALUES('settings','ops',?,unixepoch(),'success')",[auth.session.identity.username])?;
    tx.commit()?;Ok(())
 }).await?;
    Ok(Json(json!({"saved":true})))
}
async fn summary(st: &AppState) -> AppResult<Vec<Value>> {
    let interval = st.config.monitor_bg_interval_secs as i64;
    let mut data=st.db.with_conn(move|c|{
    let mut q=c.prepare("SELECT h.id,h.name,m.sampled_at,m.cpu_percent,m.mem_used_percent,m.disk_max_percent,m.container_running,m.container_total,m.net_rx_bps,m.net_tx_bps,
    (SELECT count(*) FROM monitor_incidents i WHERE i.host_id=h.id AND resolved_at IS NULL),
    EXISTS(SELECT 1 FROM collectors WHERE host_id=h.id),coalesce(unixepoch()-unixepoch(m.sampled_at)<=?1,0),
    (SELECT max(peak) FROM hourly WHERE host_id=h.id AND hour>=unixepoch()-86400),
    (SELECT coalesce(last_seen,0) FROM agents WHERE host_id=h.id),
    (SELECT version FROM agents WHERE host_id=h.id),
    (SELECT avg(cpu) FROM hourly WHERE host_id=h.id AND hour>=unixepoch()-604800 AND hour<unixepoch()-3600),
    (SELECT avg(ram) FROM hourly WHERE host_id=h.id AND hour>=unixepoch()-604800 AND hour<unixepoch()-3600),
    CASE WHEN json_valid(m.payload_json) THEN json_extract(m.payload_json,'$.docker_available') END,
    CASE WHEN json_valid(m.payload_json) THEN json_extract(m.payload_json,'$.collection_ms') END,
    CASE WHEN json_valid(m.payload_json) THEN json_extract(m.payload_json,'$.docker_status') END,
    (SELECT CASE WHEN locked=0 THEN 'enabled' ELSE 'locked' END FROM monitor_ssh_grants WHERE host_id=h.id),
    CASE WHEN json_valid(m.payload_json) THEN json_extract(m.payload_json,'$.agent_metrics') END
    FROM hosts h LEFT JOIN host_metrics m ON m.id=(SELECT id FROM host_metrics WHERE host_id=h.id ORDER BY sampled_at DESC LIMIT 1) ORDER BY h.name")?;
    let rows=q.query_map([interval*3],|r|{
        let f=|i|r.get::<_,Option<f64>>(i);
        Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"time":r.get::<_,Option<String>>(2)?,
        "cpu":f(3)?,"ram":f(4)?,"disk":f(5)?,"running":f(6)?,"total":f(7)?,"rx":f(8)?,"tx":f(9)?,"alerts":f(10)?,"persistent":r.get::<_,bool>(11)?,"live":r.get::<_,bool>(12)?,"peak24":f(13)?,"agent":r.get::<_,Option<i64>>(14)?,"agent_version":r.get::<_,Option<String>>(15)?,"cpu_baseline":f(16)?,"ram_baseline":f(17)?,
        "docker_available":r.get::<_,Option<bool>>(18)?,"collection_ms":r.get::<_,Option<u64>>(19)?,"docker_status":r.get::<_,Option<String>>(20)?,
        "ssh_grant":r.get::<_,Option<String>>(21)?,
        "agent_metrics":r.get::<_,Option<String>>(22)?.and_then(|s|serde_json::from_str::<Value>(&s).ok())}))
    })?.collect::<Result<Vec<_>,_>>()?;
    Ok(rows)
 }).await?;
    for row in &mut data {
        row["host_id"]=row["id"].clone();
        row["sampled_at"]=row["time"].clone();
        if row["docker_available"]==false {
            row["running"]=Value::Null;
            row["total"]=Value::Null;
        }
    }
    super::monitor::decorate_fleet(st,&mut data).await?;
    for row in &mut data {row["live"]=json!(row["collection_status"]=="online");}
    Ok(data)
}
async fn status(State(st): State<AppState>, _: AuthSession) -> AppResult<Json<Value>> {
    let p = policy(&st.db).await?;
    let stats=st.db.with_conn(move|c|{
    let next=|kind:&str,min:i64|->AppResult<Option<i64>>{
        if min==0{return Ok(None)}
        Ok(Some(c.query_row("SELECT coalesce(max(started),0) FROM jobs WHERE kind=?",[kind],|r|r.get::<_,i64>(0))?+min*60))
    };
    Ok(json!({"next_inspection":next("inspection",p.inspection)?,"next_backup":next("backup",p.backup)?,"active":c.query_row("SELECT count(*) FROM jobs WHERE status='running'",[],|r|r.get::<_,i64>(0))?}))
 }).await?;
    Ok(Json(
        json!({"hosts":summary(&st).await?,"interval":st.config.monitor_bg_interval_secs,"scheduler":stats}),
    ))
}
#[derive(Deserialize)]
struct Days {
    days: i64,
}
async fn metrics(
    State(st): State<AppState>,
    _: AuthSession,
    Path(host): Path<String>,
    Query(q): Query<Days>,
) -> AppResult<Json<Value>> {
    let days = q.days.clamp(1, 90);
    let bucket = if days <= 7 {
        3600
    } else if days <= 30 {
        14400
    } else {
        86400
    };
    st.db.with_conn(move|c|{
    let mut s=c.prepare("SELECT hour/?1*?1,sum(cpu)/nullif(sum(cpu_count),0),sum(ram)/sum(samples),max(disk),max(peak),max(rx),max(tx) FROM hourly WHERE host_id=?2 AND hour>=unixepoch()-?3 GROUP BY 1 ORDER BY 1")?;
    let rows=s.query_map(params![bucket,host,days*86400],|r|{let f=|i|r.get::<_,Option<f64>>(i);Ok(json!({"time":f(0)?,"cpu":f(1)?,"ram":f(2)?,"disk":f(3)?,"peak":f(4)?,"rx":f(5)?,"tx":f(6)?}))})?.collect::<Result<Vec<_>,_>>()?;
    Ok(Json(json!(rows)))
 }).await
}
pub(super) async fn start(
    st: &AppState,
    kind: String,
    target: String,
    actor: String,
) -> AppResult<i64> {
    st.db
        .with_conn(move |c| {
            c.execute(
                "INSERT INTO jobs(kind,target,actor) VALUES(?,?,?)",
                params![kind, target, actor],
            )?;
            Ok(c.last_insert_rowid())
        })
        .await
}
pub(super) async fn finish(st: &AppState, id: i64, ok: bool, report: String) -> AppResult<()> {
    st.db
        .with_conn(move |c| {
            c.execute(
                "UPDATE jobs SET finished=unixepoch(),status=?,report=? WHERE id=?",
                params![
                    if ok { "success" } else { "failed" },
                    report.chars().take(16000).collect::<String>(),
                    id
                ],
            )?;
            Ok(())
        })
        .await
}
async fn history(State(st): State<AppState>, _: UnlockedAuth) -> AppResult<Json<Value>> {
    st.db.with_conn(|c|{
    let mut q=c.prepare("SELECT id,kind,target,actor,started,finished,status,report FROM jobs UNION ALL SELECT -id,category,coalesce(host_name,''),'audit',unixepoch(timestamp),unixepoch(timestamp),status,summary FROM audit_logs ORDER BY started DESC,id DESC LIMIT 150")?;
    let rows=q.query_map([],|r|{let s=|i|r.get::<_,String>(i);Ok(json!({"id":r.get::<_,i64>(0)?,"kind":s(1)?,"target":s(2)?,"actor":s(3)?,"started":r.get::<_,i64>(4)?,"finished":r.get::<_,Option<i64>>(5)?,"status":s(6)?,"report":s(7)?}))})?.collect::<Result<Vec<_>,_>>()?;
    Ok(Json(json!(rows)))
 }).await
}
fn inspection_base(ty: ProviderType, raw: &str) -> AppResult<String> {
    let base = super::ai::provider_base(ty, raw)?;
    let url = url::Url::parse(&base)
        .map_err(|_| AppError::BadRequest("Invalid inspection URL".into()))?;
    let local = matches!(url.host(),Some(url::Host::Ipv4(ip)) if ip.is_loopback())
        || matches!(url.host(),Some(url::Host::Ipv6(ip)) if ip.is_loopback());
    if url.scheme() == "https" || (ty == ProviderType::Nexus && local) {
        Ok(base)
    } else {
        Err(AppError::BadRequest(
            "Use HTTPS or a loopback Nexus AI endpoint for inspections".into(),
        ))
    }
}
async fn inspect(
    st: &AppState,
    scope: Option<&maintenance::Triggers>,
    use_ai: bool,
) -> AppResult<String> {
    let mut data = summary(st).await?;
    if let Some(ids) = scope {
        data.retain(|row| row["id"].as_str().is_some_and(|id| ids.contains_key(id)));
    }
    if data.is_empty() {
        return Err(AppError::BadRequest("No hosts".into()));
    }
    let global = policy(&st.db).await?;
    let policies=crate::monitor::policy::load(&st.db,None).await?;
    let mut findings = vec![];
    let mut report = String::new();
    for (i, v) in data.iter_mut().enumerate() {
        let limits=policies.get(v["id"].as_str().unwrap_or_default()).cloned().unwrap_or_default().policy(&global);
        let name = v["name"].as_str().unwrap_or_default().to_owned();
        let pct = |key: &str| {
            v[key]
                .as_f64()
                .map(|n| format!("{n:.1}%"))
                .unwrap_or_else(|| "—".into())
        };
        report += &format!(
            "H{} · {} · {} · CPU {} · RAM {} · Disk {} · ⚠ {} \n\n",
            i + 1,
            name,
            if v["live"] == true {
                "在线"
            } else {
                "采样过期 / 缺失"
            },
            pct("cpu"),
            pct("ram"),
            pct("disk"),
            v["alerts"]
        );
        let mut reasons = scope
            .and_then(|triggers| triggers.get(v["id"].as_str()?))
            .cloned()
            .unwrap_or_default();
        if v["live"] != true {
            reasons.push("采样已过期，检查 Agent 心跳或 SSH 采集".to_string())
        } else {
            for (key, limit) in [
                ("cpu", limits.cpu),
                ("ram", limits.ram),
                ("disk", limits.disk),
            ] {
                if let Some(value) = v[key].as_f64() {
                    if value >= f64::from(limit) {
                        reasons.push(format!("{key} {value:.1}% ≥ {limit}%"))
                    }
                    if let Some(base) = v[format!("{key}_baseline")].as_f64()
                        && value - base >= 20.0
                    {
                        reasons.push(format!(
                            "{key} 高于近 7 天基线 {:.1} 个百分点",
                            value - base
                        ))
                    }
                }
            }
            if let (Some(running), Some(total)) = (v["running"].as_f64(), v["total"].as_f64())
                && total > running
            {
                reasons.push(format!(
                    "有 {} 个容器未运行，核实是否计划停机",
                    total - running
                ))
            }
            if v["alerts"].as_f64().unwrap_or_default() > 0.0 {
                reasons.push("存在未恢复告警".into())
            }
        }
        if !reasons.is_empty() {
            findings.push(format!("H{} · {}", i + 1, reasons.join("，")))
        }
        v["findings"] = json!(reasons);
        v.as_object_mut().unwrap().remove("agent_version");
        v.as_object_mut().unwrap().remove("id");
        v["name"] = json!(format!("H{}", i + 1));
    }
    if !findings.is_empty() {
        let keys = findings.join(" ").to_lowercase();
        report += &format!(
            "## 需关注 · {} 台\n\n{}\n\n",
            findings.len(),
            findings.join("\n\n")
        );
        let matches = st
            .db
            .with_conn(move |c| {
                let mut stmt =
                    c.prepare("SELECT title FROM runbooks ORDER BY rowid DESC LIMIT 300")?;
                let titles = stmt
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(titles
                    .into_iter()
                    .filter(|t| {
                        ["cpu", "ram", "disk", "容器", "告警", "agent", "ssh"]
                            .iter()
                            .any(|s| keys.contains(s) && t.to_lowercase().contains(s))
                    })
                    .take(5)
                    .collect::<Vec<_>>())
            })
            .await?;
        if !matches.is_empty() {
            report += &format!("相关知识库 · {}\n\n", matches.join(" / "))
        }
    } else {
        report += "未发现超阈值或基线偏移。\n\n";
    }
    if !use_ai {
        return Ok(format!("本地规则巡检 · 未请求模型\n\n{report}"));
    }
    let prompt = "用中文生成简洁的运维巡检报告。按严重性列出异常、依据和只读排查建议，区分当前 CPU 和 24h 峰值。live=false 表示采样过期或缺失，不可推断宕机。只使用给出的数据。";
    let turns = [ConversationTurn::User(
        serde_json::to_string(&data)?,
        vec![],
    )];
    let (client, key, base, model, ty) = if let Some(key) = env("OPSLINK_INSPECT_KEY") {
        let ty = ProviderType::parse(&env("OPSLINK_INSPECT_TYPE").unwrap_or_default())
            .unwrap_or(ProviderType::Openai);
        let url = env("OPSLINK_INSPECT_URL")
            .ok_or_else(|| AppError::BadRequest("Set inspection.url in opslink.toml".into()))?;
        let base = inspection_base(ty, &url)?;
        let key = super::ai::normalize_token(ty, &key)?;
        let model = env("OPSLINK_INSPECT_MODEL")
            .ok_or_else(|| AppError::BadRequest("Set inspection.model in opslink.toml".into()))?;
        (
            crate::security::proxy::apply_to_builder_async(
                st,
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_secs(45)),
                crate::security::proxy::ProxyScope::AiFallback,
            )
            .await?
            .build()
            .map_err(|_| AppError::Internal("Inspection client".into()))?,
            key,
            base,
            model,
            ty,
        )
    } else {
        if !st.vault.is_unlocked().await {
            return Ok(format!("本地巡检 · 已锁库，未配置后台模型\n\n{report}"));
        }
        let mut providers = super::routing::candidates(st, true).await?;
        if providers.is_empty() {
            let all = st.db.list_ai_providers().await?;
            if let Some(p) = all
                .iter()
                .find(|p| p.is_default && p.enabled)
                .or_else(|| all.iter().find(|p| p.enabled))
            {
                providers.push(p.clone())
            }
        }
        if providers.is_empty() {
            return Ok(format!("本地巡检 · 未配置模型\n\n{report}"));
        }
        for p in providers.into_iter().filter(|p| p.enabled) {
            let model = p.model.clone();
            let Ok(client) = super::routing::Client::new(st, p, 30).await else {
                continue;
            };
            if let Ok(reply) = client.turn(st, &model, prompt, &turns, &[], |_| {}).await
                && !reply.text.trim().is_empty()
            {
                return Ok(format!("{report}\n## AI · {model}\n\n{}", reply.text));
            }
        }
        return Err(AppError::Upstream(format!(
            "模型请求失败，以下为规则巡检结果\n\n{report}"
        )));
    };
    let endpoint = ProviderEndpoint {
        provider_type: ty,
        client: &client,
        api_key: &key,
        base_url: &base,
        model: &model,
    };
    let mut noop_text = |_s: String| {};
    let mut noop_reason = |_s: String| {};
    let mut cbs = crate::ai::gateway::adapters::StreamCallbacks {
        on_text: &mut noop_text,
        on_reasoning: &mut noop_reason,
    };
    let res = crate::ai::gateway::adapters::stream_unified_turn(
        endpoint,
        prompt,
        &turns,
        &[],
        &crate::ai::gateway::GatewayTurnOptions::default(),
        &mut cbs,
    )
    .await;
    match res {
        Ok(r) if !r.text.trim().is_empty() => {
            Ok(format!("{report}\n## AI · {model}\n\n{}", r.text))
        }
        _ => Err(AppError::Upstream(format!(
            "模型请求失败，请检查服务商设置\n\n{report}"
        ))),
    }
}
async fn launch(st: AppState, kind: String, actor: String) -> AppResult<i64> {
    let lock = match kind.as_str() {
        "inspection" => st.jobs.inspection.clone(),
        "backup" => st.jobs.backup.clone(),
        _ => return Err(AppError::BadRequest("Unknown job".into())),
    }
    .try_lock_owned()
    .map_err(|_| AppError::Conflict("Already running".into()))?;
    let id = start(&st, kind.clone(), "OpsLink".into(), actor).await?;
    tokio::spawn(async move {
        let _guard = lock;
        let res = if kind == "inspection" {
            tokio::time::timeout(Duration::from_secs(120), inspect(&st, None, true))
                .await
                .unwrap_or_else(|_| Err(AppError::Upstream("AI timeout".into())))
        } else {
            crate::backup::backup(&st).await
        };
        let _ = finish(
            &st,
            id,
            res.is_ok(),
            res.unwrap_or_else(|e| match e {
                AppError::BadRequest(v) | AppError::Upstream(v) => v,
                _ => e.code().to_string(),
            }),
        )
        .await;
    });
    Ok(id)
}
async fn manual(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(kind): Path<String>,
) -> AppResult<Json<Value>> {
    Ok(Json(
        json!({"id":launch(st,kind,auth.session.identity.username).await?}),
    ))
}
pub async fn spawn(st: AppState) -> AppResult<()> {
    maintenance::reconcile(&st.db).await?;
    maintenance::spawn(st.clone());
    tokio::spawn(async move {
        loop {
            if let Ok(p) = policy(&st.db).await {
                for (kind, min) in [("inspection", p.inspection), ("backup", p.backup)] {
                    if min>0 && st.db.with_conn(move|c|Ok(c.query_row("SELECT coalesce(max(started),0)+?1<=unixepoch() FROM jobs WHERE kind=?2",params![min*60,kind],|r|r.get::<_,bool>(0))?)).await.unwrap_or(false){
                    let _=launch(st.clone(),kind.into(),"scheduler".into()).await;
                }
                }
                if p.mute_until <= Utc::now().timestamp() && !channels().is_empty() {
                    let _ = notify(&st, p.duration).await;
                }
            }
            let _ = st
                .db
                .with_conn(|c| {
                    c.execute("DELETE FROM hourly WHERE hour<unixepoch()-7862400", [])?;
                    c.execute("DELETE FROM jobs WHERE finished<unixepoch()-7776000", [])?;
                    Ok(())
                })
                .await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
    Ok(())
}

fn channels() -> Vec<(&'static str, String)> {
    ["WEBHOOK", "FEISHU", "WECOM", "TELEGRAM"]
        .into_iter()
        .filter_map(|k| {
            let mut url = env(&format!("OPSLINK_{k}"))?;
            if k == "TELEGRAM" {
                env("OPSLINK_TELEGRAM_CHAT")?;
                url = format!("https://api.telegram.org/bot{url}/sendMessage")
            }
            url.starts_with("https://").then_some((k, url))
        })
        .collect()
}
async fn notify(st: &AppState, duration: i64) -> AppResult<()> {
    let client = crate::security::proxy::apply_to_builder_async(
        st,
        reqwest::Client::builder()
            .timeout(Duration::from_secs(6))
            .redirect(reqwest::redirect::Policy::none()),
        crate::security::proxy::ProxyScope::Notifications,
    )
    .await?
    .build()
    .map_err(|_| AppError::Internal("HTTP".into()))?;
    for (channel, url) in channels() {
        let items=st.db.with_conn(move|c|{
        let mut q=c.prepare("SELECT i.id,h.name,i.message,i.resolved_at IS NOT NULL FROM monitor_incidents i JOIN hosts h ON h.id=i.host_id LEFT JOIN alerts_sent a ON a.id=i.id AND a.channel=?
            LEFT JOIN monitor_host_policy p ON p.host_id=h.id
            WHERE coalesce(p.mute_until,0)<=unixepoch() AND (
                (a.id IS NULL AND resolved_at IS NULL AND unixepoch(last_seen)-unixepoch(started_at)>=coalesce(p.duration,?) AND unixepoch(last_seen)>unixepoch()-900)
                OR (a.resolved=0 AND resolved_at IS NOT NULL)
            ) ORDER BY i.id LIMIT 5")?;
        Ok(q.query_map(params![channel,duration],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,bool>(3)?)))?.collect::<Result<Vec<_>,_>>()?)
    }).await?;
        for (id, name, msg, done) in items {
            let text = format!(
                "OpsLink · {} · {name} · {msg}",
                if done { "恢复" } else { "告警" }
            );
            let payload = match channel {
                "TELEGRAM" => json!({"chat_id":env("OPSLINK_TELEGRAM_CHAT"),"text":text}),
                "WECOM" => json!({"msgtype":"text","text":{"content":text}}),
                "FEISHU" => json!({"msg_type":"text","content":{"text":text}}),
                _ => json!({"id":id,"text":text,"resolved":done}),
            };
            let Ok(response) = client.post(&url).json(&payload).send().await else {
                break;
            };
            if !response.status().is_success() {
                break;
            }
            if channel != "WEBHOOK" {
                let Ok(v) = response.json::<Value>().await else {
                    break;
                };
                if !match channel {
                    "TELEGRAM" => v["ok"] == true,
                    "WECOM" => v["errcode"] == 0,
                    _ => v["code"] == 0,
                } {
                    break;
                }
            }
            st.db
                .with_conn(move |c| {
                    c.execute(
                        "INSERT OR REPLACE INTO alerts_sent VALUES(?,?,?)",
                        params![id, channel, done],
                    )?;
                    Ok(())
                })
                .await?;
        }
    }
    Ok(())
}
async fn reviews(State(st): State<AppState>, auth: AuthSession) -> AppResult<Json<Value>> {
    if !matches!(auth.identity.role.as_str(), "approver" | "admin") {
        return Err(crate::security::identity::denied());
    }
    st.db.with_conn(|c|{
    let mut q=c.prepare("SELECT p.id,h.name,title,action_kind,risk_level,reviewer,decision,substr(reason || char(10) || command || char(10) || coalesce(config_diff,'') || char(10) || rollback_plan,1,10000) FROM ai_action_proposals p JOIN hosts h ON h.id=p.host_id LEFT JOIN reviews r ON p.id=r.proposal WHERE status='pending' ORDER BY p.created_at DESC LIMIT 50")?;
    let rows=q.query_map([],|r|{let s=|i|r.get::<_,Option<String>>(i);Ok(json!({"id":s(0)?,"host":s(1)?,"title":s(2)?,"kind":s(3)?,"risk":s(4)?,"by":s(5)?,"decision":s(6)?,"details":crate::ai::redactor::redact_sensitive(&s(7)?.unwrap_or_default())}))})?.collect::<Result<Vec<_>,_>>()?;
    Ok(Json(json!(rows)))
 }).await
}
async fn review(
    State(st): State<AppState>,
    auth: AuthSession,
    Json(req): Json<Value>,
) -> AppResult<Json<Value>> {
    if auth.identity.role != "approver"
        || !matches!(req["decision"].as_str(), Some("accept" | "reject"))
    {
        return Err(crate::security::identity::denied());
    }
    st.db.with_conn(move|c|{
    let tx=c.unchecked_transaction()?;
    let id=req["id"].as_str().unwrap_or_default();
    let n=tx.execute("INSERT OR IGNORE INTO reviews(proposal,reviewer,decision) SELECT id,?,? FROM ai_action_proposals WHERE id=? AND status='pending'",params![auth.identity.username,req["decision"].as_str(),id])?;
    if n!=1{return Err(AppError::Conflict("Already reviewed".into()))}
    if req["decision"]=="reject"{
        let task=tx.query_row("SELECT task_id FROM ai_action_proposals WHERE id=?",[id],|r|r.get::<_,String>(0))?;
        super::approval::decline(&tx,&task,id,"rejected")?;
    }
    tx.execute("INSERT INTO jobs(kind,target,actor,status,finished) VALUES('review',?,?,?,unixepoch())",params![id,auth.identity.username,req["decision"].as_str()])?;
    tx.commit()?;Ok(Json(json!({})))
 }).await
}
pub(super) async fn permit(st: &AppState, id: String) -> AppResult<()> {
    let dual = policy(&st.db).await?.dual;
    st.db
        .with_conn(move |c| {
            let decision = c
                .query_row("SELECT decision FROM reviews WHERE proposal=?", [id], |r| {
                    r.get::<_, String>(0)
                })
                .optional()?;
            if decision.as_deref() == Some("reject") || dual && decision.is_none() {
                return Err(AppError::Conflict(
                    "Independent review required or denied".into(),
                ));
            }
            Ok(())
        })
        .await
}
async fn books(State(st): State<AppState>, _: UnlockedAuth) -> AppResult<Json<Value>> {
    let rows = st
        .db
        .with_conn(|c| {
            let mut q =
                c.prepare("SELECT id,title,body FROM runbooks ORDER BY rowid DESC LIMIT 100")?;
            Ok(q.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?)
        })
        .await?;
    let mut out = vec![];
    for (id, title, body) in rows {
        let content = st
            .vault
            .decrypt(format!("book:{id}").as_bytes(), &body)
            .await?;
        out.push(json!({"id":id,"title":title,"body":content.as_str()}))
    }
    Ok(Json(json!(out)))
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct Book {
    id: String,
    title: String,
    body: String,
}
async fn write_book(
    State(st): State<AppState>,
    _: UnlockedAuth,
    Json(req): Json<Book>,
) -> AppResult<Json<Value>> {
    if !req.id.is_empty() {
        st.db
            .with_conn(move |c| {
                c.execute("DELETE FROM runbooks WHERE id=?", [req.id])?;
                Ok(())
            })
            .await?;
    } else {
        if req.title.is_empty()
            || req.title.len() > 160
            || req.body.is_empty()
            || req.body.len() > 32768
        {
            return Err(AppError::BadRequest("Check document length".into()));
        }
        let id = uuid::Uuid::new_v4().to_string();
        let ciphertext = st
            .vault
            .encrypt(format!("book:{id}").as_bytes(), &req.body)
            .await?;
        st.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO runbooks VALUES(?,?,?)",
                    params![id, req.title, ciphertext],
                )?;
                Ok(())
            })
            .await?;
    }
    Ok(Json(json!({})))
}

async fn replay(
    State(st): State<AppState>,
    _: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    st.db.with_conn(move|c|{
        let mut q=c.prepare("SELECT unixepoch(sampled_at),cpu_percent,mem_used_percent,disk_max_percent,container_running,container_total FROM host_metrics WHERE host_id=? AND unixepoch(sampled_at)>=unixepoch()-86400 ORDER BY sampled_at DESC LIMIT 4320")?;
        let samples=q.query_map([&id],|r|{let f=|i|r.get::<_,Option<f64>>(i);Ok(json!({"time":f(0)?,"cpu":f(1)?,"ram":f(2)?,"disk":f(3)?,"running":f(4)?,"total":f(5)?}))})?.collect::<Result<Vec<_>,_>>()?;
        let mut e=c.prepare("SELECT unixepoch(started_at) AS t,'alert',message FROM monitor_incidents WHERE host_id=?1 UNION ALL SELECT unixepoch(timestamp),action,status FROM audit_logs WHERE host_id=?1 UNION ALL SELECT started,kind,status FROM jobs WHERE substr(target,1,length(?1))=?1 ORDER BY t DESC LIMIT 300")?;
        let events=e.query_map([id],|r|Ok(json!({"time":r.get::<_,i64>(0)?,"action":r.get::<_,String>(1)?,"detail":r.get::<_,String>(2)?})))?.collect::<Result<Vec<_>,_>>()?;
        Ok(Json(json!({"samples":samples,"events":events})))
    }).await
}

#[cfg(test)]
mod gateway_tests {
    use super::*;
    #[test]
    fn inspection_allows_plain_http_only_for_loopback_nexus() {
        let nx = ProviderType::Nexus;
        assert_eq!(
            inspection_base(nx, "http://127.0.0.1:8787").unwrap(),
            "http://127.0.0.1:8787/v1"
        );
        assert_eq!(
            inspection_base(nx, "https://gateway.example/prefix/v1/models").unwrap(),
            "https://gateway.example/prefix/v1"
        );
        assert_eq!(
            inspection_base(nx, "https://gateway.example/v1/responses").unwrap(),
            "https://gateway.example/v1/responses"
        );
        assert!(inspection_base(nx, "http://127.0.0.1.example/").is_err());
        assert!(inspection_base(nx, "https://user:bad@server.example/").is_err());
        assert!(inspection_base(ProviderType::Openai, "http://127.0.0.1:8787").is_err());
    }
}
