//! Owner-only activity and short grants. Client Bearer keys cannot manage either.
use super::*;
use axum::extract::Query;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Timer {
    minutes: u32,
    #[serde(default)]
    password: String,
    #[serde(default)]
    otp: String,
}
pub(super) async fn turbo(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(timer): Json<Timer>,
) -> AppResult<Json<Value>> {
    if !matches!(timer.minutes, 0 | 5 | 15 | 30) {
        return Err(bad(
            "Choose a Turbo duration of 5, 15 or 30 minutes, or 0 to stop",
        ));
    }
    if timer.minutes > 0 {
        super::super::auth::factors::recheck(&st, &auth.session, timer.password, &timer.otp)
            .await?;
    }
    let owner = auth.session.identity.username;
    let sid = auth.session.token_hash;
    let grant = auth.session.identity.grant.ok_or(AppError::VaultLocked)?;
    let until=st.db.with_conn(move|c| {
        let tx=c.unchecked_transaction()?;
        let k=active(&tx,&id).map_err(|_|denied())?;
        if timer.minutes>0 && k.access.previous.is_some(){return Err(stale())}
        if k.owner!=owner || k.direct || !k.writable() || (k.hosts.is_empty() && !k.allows("cloud.write")){
            return Err(denied());
        }
        let until:Option<i64> = tx.query_row(
            "UPDATE client_keys SET turbo_until=CASE WHEN ?1>0 THEN min(expires,unixepoch()+60*?1) END,
                turbo_epoch=CASE WHEN ?1>0 THEN ?5 END
             WHERE id=?2 AND owner=?3 AND EXISTS (
                 SELECT 1 FROM identities i JOIN sessions s ON s.token_hash=i.token
                 WHERE i.token=?4 AND i.username=?3 AND i.grant_epoch=?5 AND unixepoch(s.expires_at)>unixepoch()
             ) RETURNING turbo_until",
            params![timer.minutes,id,owner,sid,grant],|r|r.get(0)).optional()?.ok_or_else(denied)?;
        audit(&tx,&id,&owner,"key.turbo",None,match timer.minutes {0=>"off",5=>"5min",15=>"15min",_=>"30min"})?;
        tx.commit()?;
        Ok(until)
    }).await?;
    Ok(Json(json!({"turbo_until":until})))
}

#[derive(Deserialize)]
pub(super) struct Page {
    key_id: Option<String>,
    before: Option<i64>,
}
pub(super) async fn calls(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Query(p): Query<Page>,
) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username;
    let mut calls=st.db.with_conn(move|c|{
        // Resolve submitted changes to their current state without recording arguments twice.
        let filter=if p.key_id.is_some() {"a.key_id=?2"} else {"?2 IS NULL"};
        let sql=format!("SELECT a.id,a.key_id,k.name,a.protocol,a.tool,a.host_id,a.request_id,
                         a.created,a.duration_ms,coalesce(r.phase,r.status,a.status)
            FROM client_calls a JOIN client_keys k ON k.id=a.key_id
            LEFT JOIN client_requests r ON r.key_id=a.key_id AND r.request_id=a.request_id
                   AND a.status IN ('pending','running')
            WHERE k.owner=?1 AND {filter} AND a.id<?3 AND a.created>=unixepoch()-2592000
            ORDER BY a.id DESC LIMIT 51");
        let mut q=c.prepare_cached(&sql)?;
        let rows=q.query_map(params![owner,p.key_id,p.before.unwrap_or(i64::MAX)],|row|Ok(json!({
            "id":row.get::<_,i64>(0)?, "key_id":row.get::<_,String>(1)?, "key_name":row.get::<_,String>(2)?,
            "protocol":row.get::<_,String>(3)?, "tool":row.get::<_,String>(4)?, "host_id":row.get::<_,Option<String>>(5)?,
            "request_id":row.get::<_,Option<String>>(6)?, "created":row.get::<_,i64>(7)?, "duration_ms":row.get::<_,i64>(8)?,
            "status":row.get::<_,String>(9)?
        })))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }).await?;
    let more = calls.len() > 50;
    calls.truncate(50);
    Ok(Json(json!({"calls":calls,"has_more":more})))
}

pub(super) async fn detail(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username;
    let (kid,rid)=st.db.with_conn(move|c|{
        c.query_row("SELECT r.key_id,r.request_id FROM client_requests r JOIN client_keys k ON k.id=r.key_id
                     WHERE r.id=? AND k.owner=?",params![id,owner],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))
         .optional()?.ok_or_else(||AppError::NotFound("Request unavailable".into()))
    }).await?;
    Ok(Json(actions::report(&st, &kid, &rid, None).await?))
}

pub(super) async fn dispatch(
    st: &AppState,
    k: &Key,
    protocol: &'static str,
    name: &str,
    args: Value,
) -> AppResult<Value> {
    dispatch_cancellable(st, k, protocol, name, args, None).await
}

pub(super) async fn dispatch_cancellable(
    st: &AppState,
    k: &Key,
    protocol: &'static str,
    name: &str,
    args: Value,
    cancel: Option<tokio::sync::oneshot::Receiver<()>>,
) -> AppResult<Value> {
    let start = Instant::now();
    let host = catalog::arg(&args, "host_id");
    let mut host = if name == "cloud_api_call" {
        let aid = catalog::arg(&args, "account_id");
        (!aid.is_empty() && public_id(aid)).then(|| format!("cloud:{aid}"))
    } else {
        k.permits(name, host).then(|| host.to_owned())
    };
    let tool = catalog::known_tool(name);
    let work = catalog::dispatch(st, k, name, args);
    let result = if let Some(cancel) = cancel {
        tokio::select! {
            biased;
            _ = cancel => Err(AppError::Structured {
                status: StatusCode::CONFLICT,
                code: "REQUEST_CANCELLED".into(),
                message: "Read cancelled by client".into(),
                details: Value::Null,
            }),
            value = work => value,
        }
    } else {
        work.await
    };
    // Workspace calls are audited with their workspace actor, never as a personal key.
    if k.workspace_proof.is_some() {
        if result.is_ok() {
            let original = k.clone();
            st.db.with_conn(move |c| iam::workspace_boundary(c,&original,tool)).await?;
        }
        return result;
    }
    let elapsed = start.elapsed().as_millis() as i64;
    let mut request_id = None;
    let status = match &result {
        Err(e) if e.code() == "REQUEST_CANCELLED" => "cancelled",
        Err(e) => match e.status_code() {
            StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => "denied",
            StatusCode::BAD_REQUEST | StatusCode::CONFLICT => "invalid",
            StatusCode::LOCKED => "locked",
            StatusCode::TOO_MANY_REQUESTS => "limited",
            _ => "failed",
        },
        Ok(data) if data["request_id"].is_string() && data["status"].is_string() => {
            request_id = data["request_id"].as_str().map(str::to_owned);
            host = data["host_id"].as_str().map(str::to_owned);
            catalog::arg(data, "status")
        }
        Ok(data) if data["ok"] == false || data.get("exit_code").is_some_and(|v| v != 0) => {
            "failed"
        }
        Ok(_) => "ok",
    }
    .to_owned();
    let kid = k.id.clone();
    let logged=st.db.with_conn(move|c|{
        c.prepare_cached("INSERT INTO client_calls(key_id,protocol,tool,host_id,request_id,duration_ms,status)
                   VALUES(?,?,?,?,?,?,?)")?.execute(params![kid,protocol,tool,host,request_id,elapsed,status])?;
        Ok(())
    }).await;
    // If the operation already started, never turn telemetry failure into a retry.
    if logged.is_err() {
        tracing::warn!("Client call history write failed");
    }
    result
}

pub(super) async fn metrics(
    State(st): State<AppState>,
    auth: UnlockedAuth,
) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username;
    let mut data=st.db.with_conn(move|c|{
   let mut q=c.prepare("SELECT a.duration_ms,a.status FROM client_calls a JOIN client_keys k ON k.id=a.key_id WHERE k.owner=? AND a.created>unixepoch()-3600 ORDER BY a.duration_ms")?;
   let samples=q.query_map([&owner],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
   let p=|n:usize|samples.get((samples.len()*n).div_ceil(100).saturating_sub(1)).map(|v|v.0);
   let failures=samples.iter().filter(|v|matches!(v.1.as_str(),"failed"|"limited"|"locked"|"denied"|"invalid")).count();
   let wait:Option<f64>=c.query_row("SELECT avg(r.wait_ms) FROM client_requests r JOIN client_keys k ON k.id=r.key_id WHERE k.owner=? AND r.created>unixepoch()-3600",[owner],|r|r.get(0))?;
   Ok(json!({"window_seconds":3600,"calls":samples.len(),"errors":failures,"error_rate":(!samples.is_empty()).then(||failures as f64/samples.len() as f64),"queue_avg_ms":wait,"p50_ms":p(50),"p95_ms":p(95),"p99_ms":p(99)}))
 }).await?;
    data["ssh"] = crate::ssh::pool::metrics();
    data["http"] = crate::security::access::performance();
    data["execution"]=st.db.with_conn(|c|{
        Ok(c.query_row("SELECT (SELECT count(*) FROM ws_plans WHERE status='queued'),(SELECT count(*) FROM ws_plans WHERE status='running'),(SELECT count(*) FROM ws_cloud_accounts WHERE failures>0 AND enabled=1),(SELECT count(*) FROM client_requests WHERE status='running' AND phase='queued')",[],|r|Ok(json!({"workspace_queued":r.get::<_,i64>(0)?,"workspace_running":r.get::<_,i64>(1)?,"sync_failures":r.get::<_,i64>(2)?,"client_queued":r.get::<_,i64>(3)?})))?)
    }).await?;
    Ok(Json(data))
}
