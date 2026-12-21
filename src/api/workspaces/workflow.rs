//! A small fixed runbook. Timers and incident edges can only propose a new
//! reviewable diagnostic. No shell, external callback or unbounded retry.
use super::*;
pub(in crate::api::workspaces) fn routes() -> Router<AppState> {
    Router::new().route("/{id}/workflows", get(index).post(change))
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Change {
    Create {
        name: String,
        targets: Vec<String>,
        check: String,
        condition: String,
        interval_secs: i64,
    },
    Disable {
        id: String,
    },
    Run {
        id: String,
    },
}
fn eligible(c: &Connection, a: &Actor, w: &str, ids: &[String]) -> AppResult<Access> {
    let x = access(c, a, w)?;
    for cap in ["inventory.read", "monitor.read", "plan.read", "plan.create"] {
        if !x.permits(cap) {
            return Err(denied());
        }
    }
    for id in ids {
        resource(c, &x, w, id)?;
    }
    Ok(x)
}
const QUERY: &str = "SELECT json_object('id',f.id,'actor',f.actor,'name',f.name,'targets',json(f.targets),'check',f.diagnostic,'condition',f.condition,'interval_secs',f.interval_secs,'enabled',json(iif(f.enabled,'true','false')),'next_run',f.next_run,'last_event',f.last_event,'previous',f.previous,'last_status',p.status) FROM ws_workflows f LEFT JOIN ws_plans p ON f.previous=p.id AND f.ws=p.ws WHERE f.ws=?1";
async fn index(State(st): State<AppState>, a: Actor, Path(w): Path<String>) -> Reply {
    st.db
        .with_conn(move |c| {
            if a.session.is_none() {
                return Err(denied());
            }
            let x = eligible(c, &a, &w, &[])?;
            let mut items = many(
                c,
                &format!("{QUERY} AND (?2 OR f.actor=?3) ORDER BY f.created DESC LIMIT 100"),
                params![w, x.permits("plan.approve"), a.name],
            )?;
            items.retain(|v| {
                v["targets"].as_array().is_some_and(|ids| {
                    ids.iter()
                        .all(|id| resource(c, &x, &w, id.as_str().unwrap_or_default()).is_ok())
                })
            });
            Ok(Json(json!({"items":items})))
        })
        .await
}
async fn change(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Json(d): Json<Change>,
) -> Reply {
    if a.session.is_none() {
        return Err(denied());
    }
    write(st,a,w,"plan.create",move|c,a,w|{
 match d{
 Change::Create{name,targets,check,condition,interval_secs}=>{
 if !(300..=604800).contains(&interval_secs)||!matches!(condition.as_str(),"timer"|"incident"){return Err(bad("Unknown condition or invalid run interval"))}
 let x=eligible(c,a,w,&targets)?;
 let id=uid();
 let p=Proposal{request_id:id.clone(),action:"diagnose".into(),targets,config:json!({"check":check}),priority:0};
 validate(&p)?;prepare(c,&x,w,&p)?;
 if c.query_row("SELECT count(*) FROM ws_workflows WHERE ws=? AND enabled=1",[w],|r|r.get::<_,i64>(0))?>=32{return Err(conflict())}
 c.execute("INSERT INTO ws_workflows(id,ws,actor,name,targets,diagnostic,condition,interval_secs,next_run) VALUES(?,?,?,?,?,?,?,?,?)",params![id,w,a.name,text(&name,96)?,json!(p.targets).to_string(),check,condition,interval_secs,now()+interval_secs])?;
 audit(c,a,w,"workflow.create",&id,"enabled")?;
 Ok(json!({"id":id}))
 },
 Change::Disable{id}=>{
 let v=get_one(c,w,&id)?;let x=eligible(c,a,w,&serde_json::from_value::<Vec<String>>(v["targets"].clone())?)?;
 if a.name!=v["actor"]&&!x.permits("plan.approve"){return Err(denied())}
 pause(c,a,w,&id,"disabled")?;Ok(json!({"id":id}))
 },
 Change::Run{id}=>{
 let v=get_one(c,w,&id)?;
 if a.name!=v["actor"]{return Err(denied())}
 run(c,a,w,v,true)
 }
 }
 }).await
}
fn get_one(c: &Connection, w: &str, id: &str) -> AppResult<Value> {
    many(
        c,
        &format!("{QUERY} AND f.id=?2 AND f.enabled=1"),
        params![w, id],
    )?
    .pop()
    .ok_or_else(denied)
}
fn pause(c: &Connection, a: &Actor, w: &str, id: &str, reason: &str) -> AppResult<()> {
    c.execute(
        "UPDATE ws_workflows SET enabled=0 WHERE ws=? AND id=?",
        params![w, id],
    )?;
    c.execute("UPDATE ws_plans SET status='cancelled',finished=unixepoch() WHERE ws=?1 AND id=(SELECT previous FROM ws_workflows WHERE ws=?1 AND id=?2) AND status IN('queued','pending_approval')",params![w,id])?;
    audit(c, a, w, "workflow.pause", id, reason)
}
fn run(c: &Connection, a: &Actor, w: &str, v: Value, manual: bool) -> AppResult<Value> {
    let id = field(&v, "id");
    let interval = v["interval_secs"].as_i64().ok_or_else(denied)?;
    let targets = serde_json::from_value::<Vec<String>>(v["targets"].clone())?;
    eligible(c, a, w, &targets)?;
    let last = field(&v, "last_status");
    if matches!(last, "queued" | "pending_approval" | "running") {
        if manual {
            return Err(conflict());
        }
        c.execute(
            "UPDATE ws_workflows SET next_run=? WHERE id=?",
            params![now() + interval, id],
        )?;
        return Ok(json!({"status":"waiting"}));
    }
    if !last.is_empty() && last != "success" {
        pause(c, a, w, id, "prior_not_successful")?;
        return Ok(json!({"status":"paused"}));
    }
    let mut event = v["last_event"].as_i64().unwrap_or_default();
    if v["condition"] == "incident" {
        let newest=c.query_row("SELECT max(m.id) FROM ws_resources r JOIN monitor_incidents m ON m.host_id=r.external_id WHERE r.ws=?1 AND r.kind='host' AND r.id IN (SELECT value FROM json_each(?2)) AND m.resolved_at IS NULL",params![w,v["targets"].to_string()],|r|r.get::<_,Option<i64>>(0))?.unwrap_or(0);
        if newest <= event {
            c.execute(
                "UPDATE ws_workflows SET next_run=? WHERE id=?",
                params![now() + interval, id],
            )?;
            return Ok(json!({"status":"no_new_incident"}));
        }
        event = newest
    }
    let slot = if v["condition"] == "incident" {
        event
    } else {
        now() / interval
    };
    let plan = submit(
        c,
        a,
        w,
        Proposal {
            request_id: format!("wf-{id}-{slot}"),
            action: "diagnose".into(),
            targets,
            config: json!({"check":v["check"]}),
            priority: 0,
        },
    )?;
    c.execute(
        "UPDATE ws_workflows SET next_run=?,previous=?,last_event=? WHERE id=? AND ws=?",
        params![now() + interval, field(&plan, "id"), event, id, w],
    )?;
    audit(c, a, w, "workflow.propose", id, "pending_approval")?;
    Ok(json!({"status":plan["status"],"plan_id":plan["id"]}))
}
pub(super) fn due(c: &Connection) -> AppResult<()> {
    let items = many(
        c,
        "SELECT json_object('id',id,'ws',ws,'actor',actor) FROM ws_workflows WHERE enabled=1 AND next_run<=unixepoch() ORDER BY next_run LIMIT 4",
        [],
    )?;
    for item in items {
        let id = field(&item, "id");
        let w = field(&item, "ws");
        let a = Actor {
            name: field(&item, "actor").into(),
            proof: None,
            session: None,
        };
        let v = get_one(c, w, id)?;
        c.execute_batch("SAVEPOINT run_flow")?;
        if run(c, &a, w, v, false).is_err() {
            c.execute_batch("ROLLBACK TO run_flow")?;
            pause(c, &a, w, id, "authorization_or_resource_changed")?;
        }
        c.execute_batch("RELEASE run_flow")?;
    }
    Ok(())
}
