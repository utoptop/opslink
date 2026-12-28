//! Owner-scoped safety controls and bounded projections over the durable call log.
use crate::{
    db::Database,
    error::{AppError, AppResult},
    security::{auth::UnlockedAuth, identity::denied},
    state::AppState,
};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::sse::{Event, KeepAlive, Sse},
    routing::get,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{convert::Infallible, time::Duration};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/ready", get(ready))
        .route("/control", get(overview).put(change))
        .route("/control/events", get(events))
}

async fn ready(State(st): State<AppState>) -> (StatusCode, Json<Value>) {
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        st.db.with_conn(|c| {
            Ok(
                c.query_row("SELECT max(version) FROM schema_migrations", [], |row| {
                    row.get::<_, i64>(0)
                })?,
            )
        }),
    )
    .await;
    if matches!(result, Ok(Ok(Database::VERSION))) {
        (StatusCode::OK, Json(json!({"status":"ready"})))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status":"unavailable"})),
        )
    }
}

fn policy(c: &Connection, owner: &str) -> AppResult<(bool, i64)> {
    Ok(c.query_row(
        "SELECT paused,revision FROM client_controls WHERE owner=?",
        [owner],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()?
    .unwrap_or((false, 0)))
}

pub(super) fn allow_write(c: &Connection, key: &str) -> AppResult<()> {
    let paused:bool=c.query_row("SELECT coalesce(p.paused,0) FROM client_keys k LEFT JOIN client_controls p ON p.owner=k.owner WHERE k.id=? AND k.revoked IS NULL AND k.expires>unixepoch()",[key],|r|r.get(0)).optional()?.ok_or_else(denied)?;
    if paused {
        return Err(AppError::Structured {
            status: StatusCode::LOCKED,
            code: "CLIENT_WRITES_PAUSED".into(),
            message: "Client writes paused by owner".into(),
            details: Value::Null,
        });
    }
    Ok(())
}

pub(super) fn verify_session(c: &Connection, auth: &UnlockedAuth) -> AppResult<()> {
    let id = &auth.session.identity;
    if !c.prepare_cached("SELECT 1 FROM identities i JOIN sessions s ON i.token=s.token_hash JOIN users u ON i.username=u.username WHERE i.token=? AND i.username=? AND i.grant_epoch=? AND unixepoch(s.expires_at)>unixepoch() AND u.role='admin' AND u.disabled=0 AND NOT EXISTS(SELECT 1 FROM ws_subaccounts w WHERE w.username=i.username)")?
        .exists(params![auth.session.token_hash,id.username,id.grant])? {return Err(denied())}
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    paused: bool,
    revision: i64,
    #[serde(default)]
    password: String,
    #[serde(default)]
    otp: String,
}

fn transition(
    c: &rusqlite::Transaction<'_>,
    owner: &str,
    paused: bool,
    revision: i64,
) -> AppResult<usize> {
    let (before, version) = policy(c, owner)?;
    if revision != version || before == paused {
        return Err(AppError::Conflict(
            "Control changed. Reload before confirming.".into(),
        ));
    }
    c.execute(
        "INSERT INTO client_controls(owner,paused,revision) VALUES(?1,?2,1)
        ON CONFLICT(owner) DO UPDATE SET paused=?2,revision=revision+1,changed=unixepoch()",
        params![owner, paused],
    )?;
    let cancelled = if paused {
        c.execute("UPDATE client_keys SET turbo_until=NULL,turbo_epoch=NULL WHERE owner=? AND turbo_until IS NOT NULL",[owner])?;
        c.execute("UPDATE client_requests SET status='rejected',phase='cancelled',payload='',finished=unixepoch()
            WHERE key_id IN (SELECT id FROM client_keys WHERE owner=?)
            AND (status='pending' OR (status='running' AND phase='queued'))",[owner])?
    } else {
        0
    };
    let action = if paused { "pause" } else { "resume" };
    c.execute(
        "INSERT INTO audit_logs(timestamp,category,action,summary,status,details_json)
        VALUES(?,'client_control',?,'Personal client writes','success',?)",
        params![
            chrono::Utc::now().to_rfc3339(),
            action,
            json!({"actor":owner,"revision":version+1,"cancelled":cancelled}).to_string()
        ],
    )?;
    Ok(cancelled)
}

async fn change(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(change): Json<Change>,
) -> AppResult<Json<Value>> {
    if !change.paused {
        super::auth::factors::recheck(&st, &auth.session, change.password, &change.otp).await?;
    }
    if !auth.session.identity.unlocked(&st).await {
        return Err(AppError::VaultLocked);
    }
    let cancelled = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            verify_session(&tx, &auth)?;
            let n = transition(
                &tx,
                &auth.session.identity.username,
                change.paused,
                change.revision,
            )?;
            tx.commit()?;
            Ok(n)
        })
        .await?;
    Ok(Json(
        json!({"paused":change.paused,"revision":change.revision+1,"cancelled":cancelled}),
    ))
}

// Intentionally exclude caller-supplied arguments, request IDs, results and command text.
fn snapshot(c: &Connection, owner: &str, mut after: Option<i64>) -> AppResult<Value> {
    let (paused, revision) = policy(c, owner)?;
    let (pending,queued,running):(i64,i64,i64)=c.query_row("SELECT count(*) FILTER(WHERE status='pending'),count(*) FILTER(WHERE phase='queued'),count(*) FILTER(WHERE status='running' AND phase IS NULL)
        FROM client_requests WHERE status IN ('pending','running') AND key_id IN (SELECT id FROM client_keys WHERE owner=?)",[owner],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    let active:i64=c.query_row("SELECT count(*) FROM client_keys k LEFT JOIN client_access a ON k.id=a.key_id WHERE k.owner=? AND k.revoked IS NULL AND k.expires>unixepoch() AND coalesce(a.disabled,0)=0",[owner],|r|r.get(0))?;
    if let Some(id)=after && id!=0 && !c.prepare_cached("SELECT 1 FROM client_calls a JOIN client_keys k ON k.id=a.key_id WHERE k.owner=? AND a.id=?")?.exists(params![owner,id])? {
        after=None;
    }
    let mut q=c.prepare_cached("SELECT a.id,k.name,a.protocol,a.tool,a.host_id,a.status,a.duration_ms,a.created
        FROM client_calls a JOIN client_keys k ON k.id=a.key_id WHERE k.owner=?1 AND a.id>?2 ORDER BY a.id DESC LIMIT 33")?;
    let mut calls=q.query_map(params![owner,after.unwrap_or(0)],|r|Ok(json!({
        "id":r.get::<_,i64>(0)?,"client":r.get::<_,String>(1)?,"protocol":r.get::<_,String>(2)?,
        "tool":r.get::<_,String>(3)?,"target":r.get::<_,Option<String>>(4)?,"status":r.get::<_,String>(5)?,
        "duration_ms":r.get::<_,i64>(6)?,"created":r.get::<_,i64>(7)?
    })))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let reset = after.is_none() || calls.len() > 32;
    calls.truncate(32);
    let cursor = calls
        .first()
        .and_then(|v| v["id"].as_i64())
        .or(after)
        .unwrap_or(0);
    Ok(
        json!({"revision":revision,"paused":paused,"active_keys":active,"pending":pending,"queued":queued,
        "running":running,"calls":calls,"cursor":cursor,"reset":reset}),
    )
}

async fn overview(State(st): State<AppState>, auth: UnlockedAuth) -> AppResult<Json<Value>> {
    st.db
        .with_conn(move |c| {
            verify_session(c, &auth)?;
            snapshot(c, &auth.session.identity.username, None).map(Json)
        })
        .await
}

async fn events(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    h: HeaderMap,
) -> AppResult<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>> {
    let permit = st
        .control_streams
        .clone()
        .try_acquire_owned()
        .map_err(|_| AppError::Structured {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "STREAM_LIMIT".into(),
            message: "Too many control streams".into(),
            details: Value::Null,
        })?;
    let cursor = h
        .get("last-event-id")
        .and_then(|v| v.to_str().ok()?.parse::<i64>().ok())
        .filter(|v| *v >= 0);
    // Poll only while the HTTP body is being consumed; no unbounded per-client buffer.
    let stream = futures_util::stream::unfold(
        (st, auth, cursor, permit, 0u32),
        |(st, auth, cursor, permit, step)| async move {
            if step >= 300 {
                return None;
            }
            if step > 0 {
                tokio::time::sleep(Duration::from_secs(2)).await
            }
            let check = auth.clone();
            let data = st
                .db
                .with_conn(move |c| {
                    verify_session(c, &check)?;
                    snapshot(c, &check.session.identity.username, cursor)
                })
                .await
                .ok()?;
            if !auth.session.identity.unlocked(&st).await {
                return None;
            }
            let end = data["cursor"].as_i64()?;
            let evt = Event::default()
                .event("control")
                .id(end.to_string())
                .json_data(data)
                .ok()?;
            Some((Ok(evt), (st, auth, Some(end), permit, step + 1)))
        },
    );
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stop_is_atomic_owner_scoped_and_never_replays() -> AppResult<()> {
        let db = Database::open_in_memory()?;
        db.with_conn(|c| {
            c.execute_batch("INSERT INTO users(username,role,password) VALUES('a','admin',''),('b','admin','');
                INSERT INTO client_keys(id,owner,name,digest,hint,scopes,expires,turbo_until) VALUES
                ('ka','a','personal','a','','[]',unixepoch()+3600,unixepoch()+300),
                ('kb','b','other','b','','[]',unixepoch()+3600,NULL);
                INSERT INTO client_requests(id,key_id,request_id,host_id,tool,digest,stamp,payload,status,phase) VALUES
                ('1','ka','p','h','command','x','s','hidden','pending',NULL),
                ('2','ka','q','h','command','x','s','hidden','running','queued'),
                ('3','ka','live','h','command','x','s','','running',NULL),
                ('4','kb','other','h','command','x','s','hidden','pending',NULL);")?;
            allow_write(c,"ka")?;
            let tx = c.unchecked_transaction()?;
            assert_eq!(transition(&tx,"a",true,0)?,2);
            assert!(matches!(allow_write(&tx,"ka"),Err(AppError::Structured{code,..}) if code=="CLIENT_WRITES_PAUSED"));
            allow_write(&tx,"kb")?;
            assert!(transition(&tx,"a",false,0).is_err());
            tx.commit()?;
            let a=snapshot(c,"a",None)?;
            assert_eq!(a["running"],1);
            assert_eq!(a["pending"],0);
            assert_eq!(a["queued"],0);
            assert_eq!(snapshot(c,"b",None)?["pending"],1);
            let tx=c.unchecked_transaction()?;
            transition(&tx,"a",false,1)?;
            tx.commit()?;
            assert_eq!(policy(c,"a")?,(false,2));
            assert_eq!(c.query_row("SELECT count(*) FROM client_requests WHERE phase='cancelled' AND payload='' AND status='rejected'",[],|r|r.get::<_,i64>(0))?,2);
            assert!(!c.prepare("SELECT 1 FROM client_keys WHERE turbo_until IS NOT NULL")?.exists([])?);
            assert_eq!(c.query_row("SELECT count(*) FROM audit_logs WHERE category='client_control'",[],|r|r.get::<_,i64>(0))?,2);
            Ok(())
        }).await?;
        crate::api::client_api::reconcile(&db).await?;
        db.with_conn(|c| {
            assert!(
                c.prepare("SELECT 1 FROM client_requests WHERE id='3' AND status='unknown'")?
                    .exists([])?
            );
            assert_eq!(snapshot(c, "b", None)?["pending"], 1);
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn cursor_recovers_without_cross_owner_data_or_arguments() -> AppResult<()> {
        Database::open_in_memory()?.with_conn(|c|{
            c.execute_batch("INSERT INTO users(username,role,password) VALUES('a','admin',''),('b','admin','');
                INSERT INTO client_keys(id,owner,name,digest,hint,scopes,expires) VALUES
                ('ka','a','personal','a','','[]',unixepoch()+3600),
                ('kb','b','other','b','','[]',unixepoch()+3600);")?;
            for i in 0..36 {
                c.execute("INSERT INTO client_calls(key_id,protocol,tool,status,duration_ms,request_id) VALUES(?,'mcp','fleet_status','ok',10,'private')",[if i==35{"kb"}else{"ka"}])?;
            }
            let v=snapshot(c,"a",Some(1))?;
            assert_eq!(v["calls"].as_array().unwrap().len(),32);
            assert_eq!(v["cursor"],35);
            assert_eq!(v["reset"],true);
            assert!(!v.to_string().contains("private"));
            assert!(!v.to_string().contains("other"));
            assert_eq!(snapshot(c,"a",Some(34))?["calls"].as_array().unwrap().len(),1);
            assert_eq!(snapshot(c,"a",Some(35))?["calls"],json!([]));
            assert_eq!(snapshot(c,"a",Some(36))?["reset"],true);
            Ok(())
        }).await
    }
}
