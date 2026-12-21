//! Usage of the signed-in principal only. No arbitrary SQL filters or cross-user IDs.
use crate::{error::AppResult, security::auth::UnlockedAuth, state::AppState};
use axum::{
    Json,
    extract::{Query, State},
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::HashMap;

pub async fn dashboard(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult<Json<Value>> {
    Ok(Json(
        read(
            &st,
            auth.session.identity.username,
            q.get("session").cloned().unwrap_or_default(),
            String::new(),
            "dashboard".into(),
        )
        .await?,
    ))
}
pub async fn read(
    st: &AppState,
    actor: String,
    sid: String,
    id: String,
    view: String,
) -> AppResult<Value> {
    st.db.with_conn(move|c|{
        if view=="get_context_breakdown"{
            let last=c.query_row("SELECT json_extract(u.metadata,'$.context') FROM ai_usage_records u JOIN ai_tasks t ON t.id=u.task_id WHERE t.actor=? AND t.id=? ORDER BY u.id DESC LIMIT 1",params![actor,id],|r|r.get::<_,Option<String>>(0)).optional()?.flatten();
            return Ok(last.and_then(|s|serde_json::from_str(&s).ok()).unwrap_or(json!({"available":false})))
        }
        let mut result=json!({"currency":"USD","timezone":"UTC","cost_includes_estimates":true});
        let groups:&[(&str,&str,&str)]=match view.as_str(){
            "get_task_usage"=>&[("task","t.id","t.id=?3")],
            "get_session_usage"=>&[("session","t.session_id","t.session_id=?2")],
            "get_model_usage_summary"=>&[("models","u.model","u.created>=unixepoch('now','start of month')")],
            _=>&[("session","t.session_id","t.session_id=?2"),("messages","t.id","t.session_id=?2"),("today","'today'","u.created>=unixepoch('now','start of day')"),("week","'week'","u.created>=unixepoch('now','start of day','-6 days')"),("month","'month'","u.created>=unixepoch('now','start of month')"),("models","u.model","u.created>=unixepoch('now','start of month')")]
        };
        for (name,key,filter) in groups{
            let sql=format!("SELECT {key} AS label,sum(coalesce(json_array_length(u.metadata,'$.attempts'),1) + CASE WHEN json_array_length(u.metadata,'$.attempts')=0 THEN 1 ELSE 0 END),sum(u.units_in),sum(u.units_out),sum(CASE WHEN u.units_in IS NULL THEN u.estimate+u.estimate_out ELSE 0 END),sum(u.charge),count(*)-count(u.charge),sum(json_extract(u.metadata,'$.cached_tokens')),sum(json_extract(u.metadata,'$.reasoning_tokens')),sum(CASE WHEN json_extract(u.metadata,'$.cached_tokens') IS NOT NULL THEN u.units_in END)
            FROM ai_usage_records u JOIN ai_tasks t ON u.task_id=t.id WHERE t.actor=?1 AND ?2 IS NOT NULL AND ?3 IS NOT NULL AND {filter} GROUP BY 1 ORDER BY max(u.id) DESC LIMIT 100");
            let mut q=c.prepare(&sql)?;
            let rows=q.query_map(params![actor,sid,id],|r|{
                let n=|i|r.get::<_,Option<i64>>(i);
                Ok(json!({"key":r.get::<_,String>(0)?,"requests":n(1)?,"input":n(2)?,"output":n(3)?,"estimated_tokens":n(4)?,"cost":r.get::<_,Option<f64>>(5)?,"unpriced":n(6)?,"cached":n(7)?,"reasoning":n(8)?,"cache_input":n(9)?}))
            })?.collect::<Result<Vec<_>,_>>()?;
            result[*name]=json!(rows);
        }
        Ok(result)
    }).await
}
