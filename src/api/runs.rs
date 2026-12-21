//! Tasks belong to the server. The browser is only a subscriber.
use crate::{
    db::models::AiChatMessageRecord,
    error::{AppError, AppResult},
    security::auth::UnlockedAuth,
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, State},
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub struct Runs {
    entries: Mutex<HashMap<String, Arc<Run>>>,
    pub signal: tokio::sync::Notify,
}
pub struct Run {
    pub lease: String,
    pub partial: Mutex<AiChatMessageRecord>,
    pub cancel: CancellationToken,
}
pub struct Reservation {
    pub task: Arc<Run>,
    pool: Arc<Runs>,
    key: String,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        self.pool.entries.lock().unwrap().remove(&self.key);
    }
}
impl Runs {
    pub fn reserve(self: &Arc<Self>, key: String, model: String) -> AppResult<Reservation> {
        let mut entries = self.entries.lock().unwrap();
        if entries.contains_key(&key) {
            return Err(AppError::Conflict(
                "A reply is already running for this conversation".into(),
            ));
        }
        if entries.len() >= 12 {
            return Err(AppError::Conflict("Too many active conversations".into()));
        }
        let task = Arc::new(Run {
            lease: uuid::Uuid::new_v4().to_string(),
            cancel: CancellationToken::new(),
            partial: Mutex::new(AiChatMessageRecord {
                id: uuid::Uuid::new_v4().to_string(),
                session_id: key.clone(),
                role: "assistant".into(),
                model: Some(model),
                content: String::new(),
                attachments: vec![],
                tools: json!([]),
                proposal_ids: vec![],
                error: None,
                created_at: chrono::Utc::now().to_rfc3339(),
            }),
        });
        entries.insert(key.clone(), task.clone());
        Ok(Reservation {
            task,
            pool: self.clone(),
            key,
        })
    }
    pub fn active(&self, key: &str) -> Option<Arc<Run>> {
        self.entries.lock().unwrap().get(key).cloned()
    }
}

use super::ai::AiChatRequest;
use axum::{
    extract::Query,
    http::HeaderMap,
    response::sse::{Event, KeepAlive, Sse},
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{convert::Infallible, time::Duration};

pub fn conflict() -> AppError {
    AppError::Conflict("任务状态已变化，请刷新后核对".into())
}
pub fn event(c: &Connection, id: &str, name: &str, info: Value) -> AppResult<()> {
    c.execute(
        "INSERT INTO ai_task_events(task_id,event,info) VALUES(?,?,?)",
        params![id, name, info.to_string()],
    )?;
    Ok(())
}
pub async fn owner(st: &AppState, auth: &UnlockedAuth, sid: &str) -> AppResult<()> {
    let actor = auth.session.identity.username.clone();
    let id = sid.to_owned();
    st.db
        .with_conn(move |c| {
            if c.query_row(
                "SELECT EXISTS(SELECT 1 FROM ai_sessions WHERE id=? AND owner IS NOT ?)",
                params![id, actor],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(AppError::NotFound("Unknown conversation".into()));
            }
            Ok(())
        })
        .await
}
pub async fn list(State(st): State<AppState>, auth: UnlockedAuth) -> AppResult<Json<Value>> {
    let actor = auth.session.identity.username;
    st.db.with_conn(move|c|{
 let mut q=c.prepare("SELECT session_id FROM ai_tasks WHERE actor=? AND status IN ('running','planning','verifying','recovering','executing')")?;
 let sessions=q.query_map([actor],|r|r.get::<_,String>(0))?.collect::<Result<Vec<_>,_>>()?;
 Ok(Json(json!({"sessions":sessions})))
 }).await
}
pub async fn stop(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    owner(&st, &auth, &id).await?;
    if let Some(run) = st.runs.active(&id) {
        let task = run.partial.lock().unwrap().id.clone();
        let _ = action(
            State(st),
            auth,
            Path(task),
            Json(json!({"action":"cancel"})),
        )
        .await?;
        return Ok(Json(json!({"stopping":true})));
    }
    Ok(Json(json!({"stopping":false})))
}
pub async fn pending(st: &AppState, sid: String) -> AppResult<Option<AiChatMessageRecord>> {
    st.db.with_conn(move|c|{
 let raw=c.query_row("SELECT id,model,partial,reason,status FROM ai_tasks WHERE session_id=? AND status NOT IN ('success','completed','failed','cancelled','partially_completed')",[&sid],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,String>(4)?))).optional()?;
 Ok(raw.map(|(id,model,partial,reason,status)|{
 let mut m=partial.and_then(|s|serde_json::from_str(&s).ok()).unwrap_or(AiChatMessageRecord{id,session_id:sid,role:"assistant".into(),content:String::new(),tools:json!([]),proposal_ids:vec![],model:Some(model),attachments:vec![],error:None,created_at:chrono::Utc::now().to_rfc3339()});
 m.error=reason.or_else(||(status=="interrupted").then(||"服务中断，请在任务面板中核对检查点。".into()));m}))
 }).await
}

fn value(s: String) -> Value {
    serde_json::from_str(&s).unwrap_or(Value::Null)
}
async fn read(
    st: &AppState,
    actor: String,
    id: Option<String>,
    session: Option<String>,
) -> AppResult<Vec<Value>> {
    st.db.with_conn(move|c|{
 let mut q=c.prepare("SELECT t.id,t.session_id,s.title,t.model,t.status,t.attempts,t.touched,t.has_tools,t.in_units,t.out_units,t.created,t.revision,t.rounds,t.calls,t.reason,t.cost,t.plan,t.scope,substr(m.content,1,512),t.cancel_requested,t.active_secs,t.priority,t.retries,t.heartbeat,t.completed,t.provider,t.result
 FROM ai_tasks t JOIN ai_sessions s ON s.id=t.session_id LEFT JOIN ai_messages m ON m.id=t.user_message
 WHERE t.actor=?1 AND (?2 IS NULL OR t.id=?2) AND (?3 IS NULL OR t.session_id=?3)
 ORDER BY t.completed IS NULL AND t.status NOT IN ('success','failed','cancelled') DESC,t.touched DESC,t.rowid DESC LIMIT ?4")?;
 let limit=if session.is_some(){1}else{100};
 let rows=q.query_map(params![actor,id,session,limit],|r|{
 let s=|i|r.get::<_,String>(i);let n=|i|r.get::<_,i64>(i);let opt=|i|r.get::<_,Option<String>>(i);
 Ok(json!({"id":s(0)?,"session":s(1)?,"title":s(2)?,"model":s(3)?,"status":s(4)?,"attempts":n(5)?,"time":n(6)?,"tools":n(7)?!=0,"input":n(8)?,"output":n(9)?,"created":n(10)?,"revision":n(11)?,"rounds":n(12)?,"calls":n(13)?,"reason":opt(14)?,"cost":r.get::<_,Option<f64>>(15)?,"plan":value(s(16)?),"hosts":value(s(17)?),"goal":opt(18)?,"cancel_requested":n(19)?!=0,"active":n(20)?,"priority":n(21)?,"retries":n(22)?,"heartbeat":r.get::<_,Option<i64>>(23)?,"completed":r.get::<_,Option<i64>>(24)?,"provider":s(25)?,"verification":opt(26)?.map(value)}))
 })?.collect::<Result<Vec<_>,_>>()?;Ok(rows)
 }).await
}
pub async fn tasks(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Query(query): Query<HashMap<String, String>>,
) -> AppResult<Json<Value>> {
    Ok(Json(Value::Array(
        read(
            &st,
            auth.session.identity.username,
            None,
            query.get("session").cloned(),
        )
        .await?,
    )))
}
pub async fn detail(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let mut item = read(&st, auth.session.identity.username, Some(id.clone()), None)
        .await?
        .pop()
        .ok_or_else(conflict)?;
    item["limits"] = json!(super::engine::Limits::load());
    let extra=st.db.with_conn(move|c|{
 let mut q=c.prepare("SELECT id,step,call_id,tool,host,ok,result,digest,created FROM ai_evidence WHERE task_id=? ORDER BY rowid LIMIT 128")?;
 let records=q.query_map([&id],|r|{let s=|i|r.get::<_,String>(i);Ok(json!({"id":s(0)?,"step":r.get::<_,i64>(1)?,"call_id":s(2)?,"tool":s(3)?,"host":r.get::<_,Option<String>>(4)?,"ok":r.get::<_,bool>(5)?,"result":value(s(6)?),"hash":s(7)?,"time":r.get::<_,i64>(8)?}))})?.collect::<Result<Vec<_>,_>>()?;
 let mut q=c.prepare("SELECT a.id,a.expires,a.status,e.result FROM ai_action_proposals a LEFT JOIN ai_action_executions e ON a.id=e.approval_id WHERE task_id=? ORDER BY a.rowid")?;
 let approvals=q.query_map([&id],|r|Ok(json!({"id":r.get::<_,String>(0)?,"expires":r.get::<_,i64>(1)?,"status":r.get::<_,String>(2)?,"execution":r.get::<_,Option<String>>(3)?.map(value)})))?.collect::<Result<Vec<_>,_>>()?;
 let mut q=c.prepare("SELECT provider,model,units_in,units_out,estimate,estimate_out,charge,duration_ms,ok,metadata,created FROM ai_usage_records WHERE task_id=? ORDER BY id LIMIT 64")?;
 let usage=q.query_map([&id], |r|{
    let measured=r.get::<_,Option<i64>>(2)?;
    Ok(json!({"provider":r.get::<_,String>(0)?,"model":r.get::<_,String>(1)?,"estimated":measured.is_none(),
        "input":measured.unwrap_or(r.get(4)?),"output":r.get::<_,Option<i64>>(3)?.unwrap_or(r.get(5)?),
        "cost":r.get::<_,Option<f64>>(6)?,"ms":r.get::<_,i64>(7)?,"ok":r.get::<_,bool>(8)?,"meta":value(r.get(9)?),"time":r.get::<_,i64>(10)?}))
 })?.collect::<Result<Vec<_>,_>>()?;
 Ok((records,approvals,usage))
 }).await?;
    item["usage"] = Value::Array(extra.2);
    item["evidence"] = Value::Array(extra.0);
    item["approvals"] = Value::Array(extra.1);
    Ok(Json(item))
}
pub async fn events(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>> {
    let actor = auth.session.identity.username.clone();
    if read(&st, actor.clone(), Some(id.clone()), None)
        .await?
        .is_empty()
    {
        return Err(conflict());
    }
    let after = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .or_else(|| q.get("after").map(String::as_str))
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let stream = futures_util::stream::unfold(
        (after, vec![], false),
        move |(mut after, mut queue, mut end): (i64, Vec<(i64, String)>, bool)| {
            let st = st.clone();
            let id = id.clone();
            let actor = actor.clone();
            let auth = auth.clone();
            async move {
                loop {
                    if let Some((seq, body)) = queue.pop() {
                        after = seq;
                        return Some((
                            Ok(Event::default().id(seq.to_string()).data(body)),
                            (after, queue, end),
                        ));
                    }
                    if end || !auth.session.identity.unlocked(&st).await {
                        return None;
                    }
                    let k = id.clone();
                    let a = actor.clone();
                    let token = auth.session.token_hash.clone();
                    (queue,end)=st.db.with_conn(move|c|{
 let status=c.query_row("SELECT status FROM ai_tasks WHERE id=? AND actor=? AND EXISTS(SELECT 1 FROM sessions WHERE token_hash=? AND unixepoch(expires_at)>unixepoch())",params![k,a,token],|r|r.get::<_,String>(0))?;
 let mut stmt=c.prepare("SELECT seq,event,info,created FROM ai_task_events WHERE task_id=? AND seq>? ORDER BY seq LIMIT 64")?;
 let mut rows=stmt.query_map(params![k,after],|r|{let seq=r.get::<_,i64>(0)?;Ok((seq,json!({"id":seq,"event":r.get::<_,String>(1)?,"info":value(r.get(2)?),"time":r.get::<_,i64>(3)?}).to_string()))})?.collect::<Result<Vec<_>,_>>()?;
 rows.reverse();let end=rows.len()<64&&matches!(status.as_str(),"completed"|"success"|"cancelled"|"failed"|"partially_completed");Ok((rows,end))
 }).await.ok()?;
                    if queue.is_empty() && !end {
                        tokio::time::sleep(Duration::from_millis(1100)).await
                    }
                }
            }
        },
    );
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

async fn restart(st: AppState, auth: UnlockedAuth, id: String, auto: bool) -> AppResult<()> {
    let k = id.clone();
    let actor = auth.session.identity.username.clone();
    let (data,user,sid,provider,model)=st.db.with_conn(move|c|{
 c.query_row("SELECT payload,user_message,session_id,provider,model FROM ai_tasks WHERE id=?1 AND actor=?2 AND cancel_requested=0 AND (status IN('recovering','queued') OR (?3=0 AND status IN('interrupted','paused','budget_exceeded'))) AND (has_tools=0 OR checkpoint IS NOT NULL)",params![k,actor,auto],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?))).optional()?.ok_or_else(conflict)
 }).await?;
    let payload = st
        .vault
        .decrypt(format!("task:{id}").as_bytes(), &data)
        .await?;
    let mut req: AiChatRequest = serde_json::from_str(&payload)?;
    req.session_id = Some(sid);
    req.route = false;
    req.provider_id = Some(provider);
    req.model_override = Some(model);
    req.resume = Some((id, user, String::new()));
    let _subscriber = super::ai::ai_chat_stream(State(st), auth, Json(req)).await?;
    Ok(())
}
pub fn wake(st: AppState, auth: UnlockedAuth) {
    tokio::spawn(async move {
        if let Err(e) = drain(&st, &auth).await {
            tracing::warn!(code = e.code(), "agent delivery deferred")
        }
    });
}
async fn drain(st: &AppState, auth: &UnlockedAuth) -> AppResult<()> {
    let actor = auth.session.identity.username.clone();
    let ids=st.db.with_conn(move|c|{
 let mut q=c.prepare("SELECT t.id FROM ai_tasks t LEFT JOIN ai_event_outbox o ON t.id=o.task_id WHERE actor=? AND ((t.status='queued' AND t.created<unixepoch()-3) OR (t.status='recovering' AND o.available<=unixepoch() AND o.dead=0)) ORDER BY priority DESC,created LIMIT 12")?;
 Ok(q.query_map([actor],|r|r.get::<_,String>(0))?.collect::<Result<Vec<_>,_>>()?)
 }).await?;
    for id in ids {
        if !auth.session.identity.unlocked(st).await {
            break;
        }
        if let Err(err) = restart(st.clone(), auth.clone(), id.clone(), true).await {
            tracing::warn!(task=%id,code=err.code(),"agent delivery deferred");
            if matches!(err, AppError::Conflict(_) | AppError::VaultLocked) {
                continue;
            }
            st.db.with_conn(move|c|{
 let tx=c.unchecked_transaction()?;
 tx.execute("UPDATE ai_event_outbox SET attempts=attempts+1,available=unixepoch()+min(60,2<<attempts),dead=attempts>=4 WHERE task_id=?",[&id])?;
 tx.execute("UPDATE ai_tasks SET status='paused', reason='恢复失败，请核对主机及模型配置' WHERE id=? AND (status='queued' OR EXISTS(SELECT 1 FROM ai_event_outbox WHERE task_id=ai_tasks.id AND dead=1))",[id])?;
 tx.commit()?;Ok(())
 }).await?;
        }
    }
    Ok(())
}
pub fn queue(c: &Connection, task: &str) -> AppResult<()> {
    let auto = super::engine::Limits::load().auto_resume;
    c.execute(
        "UPDATE ai_tasks SET status=?,lease=NULL,reason=? WHERE id=?",
        params![
            if auto { "recovering" } else { "paused" },
            if auto {
                None
            } else {
                Some("自动续跑已关闭")
            },
            task
        ],
    )?;
    if auto {
        event(c, task, "agent.resuming", json!({}))?;
        c.execute(
            "INSERT OR IGNORE INTO ai_event_outbox(task_id) VALUES(?)",
            [task],
        )?;
    }
    Ok(())
}
fn cancel(c: &Connection, id: &str, why: &str) -> AppResult<()> {
    let (sid, model, partial) = c.query_row(
        "SELECT session_id,model,partial FROM ai_tasks WHERE id=?",
        [id],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        },
    )?;
    let m = partial.and_then(|s| serde_json::from_str::<AiChatMessageRecord>(&s).ok());
    c.execute("INSERT INTO ai_messages(id,session_id,role,content,tools_json,proposal_ids_json,error,model,created_at) VALUES(?,?,'assistant',?,?,?,?,?,?)",params![id,sid,m.as_ref().map(|m|m.content.as_str()).unwrap_or(""),m.as_ref().map(|m|m.tools.to_string()).unwrap_or("[]".into()),serde_json::to_string(&m.as_ref().map(|m|m.proposal_ids.clone()).unwrap_or_default())?,why,model,chrono::Utc::now().to_rfc3339()])?;
    c.execute("UPDATE ai_tasks SET status='cancelled',cancel_requested=1,reason=?,payload=NULL,partial=NULL,checkpoint=NULL,lease=NULL WHERE id=?",params![why,id])?;
    Ok(())
}
pub async fn action(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> AppResult<Json<Value>> {
    let op = body["action"].as_str().unwrap_or("").to_string();
    if op == "resume" {
        restart(st, auth, id, false).await?;
        return Ok(Json(json!({"ok":true})));
    }
    let actor = auth.session.identity.username;
    let requested = id.clone();
    let sid=st.db.with_conn(move|c|{
 let tx=c.unchecked_transaction()?;
 let (sid,status)=tx.query_row("SELECT session_id,status FROM ai_tasks WHERE id=? AND actor=?",params![id,actor],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).optional()?.ok_or_else(conflict)?;
 if matches!(status.as_str(),"failed"|"completed"|"success"|"cancelled"|"partially_completed"){return Err(conflict())}
 match op.as_str(){
 "cancel"|"discard"=>{
 if status=="executing"{
 tx.execute("UPDATE ai_tasks SET cancel_requested=1,reason='已请求取消，等待远端真实结果' WHERE id=?",[&id])?;
 event(&tx,&id,"agent.cancel_requested",json!({}))?;
 }else{
 if tx.execute("UPDATE ai_action_proposals SET status='cancelled',decided_at=CURRENT_TIMESTAMP WHERE task_id=? AND status='pending'",[&id])?>0{event(&tx,&id,"approval.cancelled",json!({}))?;}
 cancel(&tx,&id,"Cancelled by user · 已执行操作不会自动回滚")?;
 }}
 "pause" if matches!(status.as_str(),"planning"|"running"|"verifying"|"recovering"|"queued")=>{
 tx.execute("UPDATE ai_tasks SET status='paused',lease=NULL,reason='用户暂停' WHERE id=?",[&id])?;
 }
 _=>return Err(conflict())
 }
 tx.commit()?;Ok(sid)
 }).await?;
    if let Some(r) = st.runs.active(&sid)
        && r.partial.lock().unwrap().id == requested
    {
        r.cancel.cancel()
    }
    Ok(Json(json!({"ok":true})))
}
pub(super) fn cancelled(c: &Connection, id: &str) -> AppResult<()> {
    cancel(c, id, "已取消后续步骤，执行结果见审批记录")
}

async fn recover_inner(st: &AppState, boot: bool) -> AppResult<()> {
    st.db.with_conn(move|c|{
 let tx=c.unchecked_transaction()?;
 if boot{tx.execute("UPDATE jobs SET status='interrupted',finished=unixepoch() WHERE status='running'",[])?;}
 tx.execute("UPDATE ai_tasks SET status='interrupted',lease=NULL WHERE status IN ('planning','running','verifying') AND (? OR heartbeat<unixepoch()-60)",[boot])?;
 tx.execute("INSERT OR IGNORE INTO ai_event_outbox(task_id) SELECT id FROM ai_tasks WHERE status='interrupted' AND checkpoint IS NOT NULL AND payload IS NOT NULL AND cancel_requested=0",[])?;
 tx.execute("UPDATE ai_tasks SET status='recovering' WHERE status='interrupted' AND id IN(SELECT task_id FROM ai_event_outbox)",[])?;
 let rows={let mut q=tx.prepare("SELECT p.id,p.task_id,p.status FROM ai_action_proposals p LEFT JOIN ai_action_executions e ON p.id=e.approval_id WHERE (p.status='pending' AND p.expires<=unixepoch()) OR (p.status IN ('approved','executing') AND (? OR e.started<unixepoch()-240)) LIMIT 128")?;
 q.query_map([boot],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?.collect::<Result<Vec<_>,_>>()?};
 for (id,task,status) in rows{
 if status=="pending"{
 super::approval::decline(&tx,&task,&id,"expired")?;
 }else{
 tx.execute("UPDATE ai_action_proposals SET status='unknown',completed_at=CURRENT_TIMESTAMP WHERE id=?",[&id])?;
 tx.execute("UPDATE ai_action_executions SET status='unknown',finished=unixepoch(),result=json_object('status','unknown','execution_id',id,'approval_id',approval_id,'error_type','worker_interrupted') WHERE approval_id=?",[&id])?;
 event(&tx,&task,"execution.unknown",json!({"approval_id":id}))?;
 tx.execute("UPDATE ai_tasks SET status='execution_unknown',reason='执行中断，需人工核实，禁止重放' WHERE id=?",[task])?;
 }}
 tx.commit()?;Ok(())
 }).await
}
pub async fn recover(st: &AppState) -> AppResult<()> {
    recover_inner(st, true).await
}
pub fn worker(st: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::select! {_=st.runs.signal.notified()=>{},_=tokio::time::sleep(Duration::from_secs(5))=>{}}
            if let Err(e) = recover_inner(&st, false).await {
                tracing::warn!(code = e.code(), "agent recovery deferred");
                continue;
            }
            let Some(epoch) = st.vault.epoch().await else {
                continue;
            };
            let tokens=st.db.with_conn(move|c|{
 let mut q=c.prepare("SELECT i.token FROM identities i JOIN sessions s ON s.token_hash=i.token WHERE i.grant_epoch=? AND unixepoch(s.expires_at)>unixepoch() AND EXISTS(SELECT 1 FROM ai_tasks WHERE actor=i.username AND status IN ('queued','recovering')) GROUP BY i.username LIMIT 12")?;
 Ok(q.query_map([epoch],|r|r.get::<_,String>(0))?.collect::<Result<Vec<_>,_>>()?)
 }).await.unwrap_or_default();
            for token_hash in tokens {
                if let Ok(identity) =
                    crate::security::identity::lookup(&st, token_hash.clone()).await
                {
                    let auth = UnlockedAuth {
                        session: crate::security::auth::AuthSession {
                            token_hash,
                            identity,
                        },
                    };
                    if let Err(e) = drain(&st, &auth).await {
                        tracing::warn!(code = e.code(), "agent queue unavailable")
                    }
                }
            }
        }
    });
}
