use super::*;
#[path = "workflow.rs"]
pub(super) mod workflow;
use super::cloud::writes;
use crate::api::client_api::team;
use accounts::{manage, write};
use inventory::resource;
use std::time::Duration;
use tokio::sync::Notify;
static WAKE: Notify = Notify::const_new();

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    approvals: i64,
    production_approvals: i64,
    max_batch: usize,
    window_start: i64,
    window_end: i64,
}
impl Policy {
    fn valid(&self) -> bool {
        (1..=5).contains(&self.approvals)
            && (self.approvals..=5).contains(&self.production_approvals)
            && (1..=25).contains(&self.max_batch)
            && 0 <= self.window_start
            && self.window_start < self.window_end
            && self.window_end <= 24
    }
    fn open(&self) -> bool {
        (self.window_start..self.window_end).contains(&(now() / 3600 % 24))
    }
}
pub(super) async fn policy(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Json(d): Json<Policy>,
) -> Reply {
    if !d.valid() {
        return Err(bad("Invalid UTC window, approval count or batch size"));
    }
    manage(st,a,w,"policy.manage",move|c,a,w|{
 c.execute("UPDATE ws_spaces SET policy=?,revision=revision+1 WHERE id=?",params![json!(d).to_string(),w])?;
 c.execute("UPDATE ws_plans SET status='cancelled',finished=unixepoch() WHERE ws=? AND status IN('queued','pending_approval')",[w])?;
 audit(c,a,w,"policy.change",w,"ok")?;Ok(json!(d))
 }).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    resource_id: String,
    key_id: String,
}
pub(super) async fn bind(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Json(d): Json<Binding>,
) -> Reply {
    platform(&st, &a).await?;
    manage(st, a, w, "policy.manage", move |c, a, w| {
        let r = resource(c, &access(c, a, w)?, w, &d.resource_id)?;
        if r["kind"] != "host" {
            return Err(denied());
        }
        c.execute(
            "DELETE FROM ws_bindings WHERE ws=? AND resource=?",
            params![w, d.resource_id],
        )?;
        if !d.key_id.is_empty() {
            let (generation, epoch) =
                team::grant(c, &d.key_id, field(&r, "external_id"), Some(&a.name))?;
            c.execute(
                "INSERT INTO ws_bindings VALUES(?,?,?,?,?)",
                params![w, d.resource_id, d.key_id, generation, epoch],
            )?;
        }
        c.execute(
            "UPDATE ws_resources SET version=version+1,updated=unixepoch() WHERE ws=? AND id=?",
            params![w, d.resource_id],
        )?;
        audit(
            c,
            a,
            w,
            "diagnose.bind",
            &d.resource_id,
            if d.key_id.is_empty() {
                "removed"
            } else {
                "bound"
            },
        )?;
        Ok(json!({"ok":true}))
    })
    .await
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proposal {
    request_id: String,
    action: String,
    targets: Vec<String>,
    config: Value,
    #[serde(default)]
    priority: u8,
}
fn validate(d: &Proposal) -> AppResult<()> {
    if d.priority > 2
        || d.targets.is_empty()
        || d.targets.len() > 25
        || !text(&d.request_id, 100)?
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
        || !d.config.is_object()
    {
        return Err(bad("Invalid request or targets"));
    }
    let o = d.config.as_object().ok_or_else(denied)?;
    let ok = match d.action.as_str() {
        "desired" => {
            !o.is_empty()
                && o.iter().all(|(k, v)| match k.as_str() {
                    "enabled" => v.is_boolean(),
                    "replicas" => v.as_u64().is_some_and(|n| n <= 1000),
                    "cpu" | "ram" | "disk" => v.as_u64().is_some_and(|n| (1..=100).contains(&n)),
                    "image" => v.as_str().is_some_and(|s| {
                        text(s, 200).is_ok()
                            && !s.contains("://")
                            && s.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"./_:-".contains(&b))
                    }),
                    _ => false,
                })
        }
        "rollback" => o.is_empty(),
        "cloud" => d.targets.len() == 1 && writes::valid(&d.config),
        "diagnose" => {
            o.len() == 1
                && crate::monitor::platform::diagnostic(field(&d.config, "check")).is_some()
        }
        _ => false,
    };
    if !ok {
        return Err(bad("Unknown action or invalid configuration"));
    }
    Ok(())
}
fn binding(c: &Connection, w: &str, r: &Value) -> AppResult<(String, i64, String)> {
    let (kid, g, e) = c
        .query_row(
            "SELECT kid,generation,epoch FROM ws_bindings WHERE ws=? AND resource=?",
            params![w, field(r, "id")],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(denied)?;
    if team::grant(c, &kid, field(r, "external_id"), None)? != (g, e.clone()) {
        return Err(denied());
    }
    Ok((kid, g, e))
}
fn desired(c: &Connection, w: &str, id: &str, skip: i64) -> AppResult<(i64, Value)> {
    let row=c.query_row("SELECT rev,config FROM ws_versions WHERE ws=? AND resource=? ORDER BY rev DESC LIMIT 1 OFFSET ?",params![w,id,skip],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?))).optional()?;
    match row {
        Some((rev, s)) => Ok((rev, serde_json::from_str(&s)?)),
        None => Ok((0, json!({}))),
    }
}
fn prepare(c: &Connection, x: &Access, w: &str, d: &Proposal) -> AppResult<(Value, i64, bool)> {
    let (raw, rev) = c.query_row(
        "SELECT policy,revision FROM ws_spaces WHERE id=?",
        [w],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
    )?;
    let p: Policy = serde_json::from_str(&raw)?;
    if !p.valid() || d.targets.len() > p.max_batch {
        return Err(bad("Batch exceeds policy"));
    }
    let mut diff = vec![];
    let mut impact = vec![];
    let mut total_dependencies = 0;
    let mut production = false;
    let mut unique = std::collections::HashSet::new();
    for id in &d.targets {
        if !unique.insert(id) {
            return Err(bad("Duplicate target"));
        }
        let r = resource(c, x, w, id)?;
        production |= r["environment"] == "production";
        let mut row = json!({"id":id,"name":r["name"],"environment":r["environment"],"version":r["version"],"kind":r["kind"]});
        if d.action == "cloud" {
            if !x.permits("cloud.propose") || !x.permits("cloud.read") || !x.hosts.is_empty() {
                return Err(denied());
            }
            row["cloud"] = writes::preview(c, w, &r, &d.config)?;
        } else if d.action == "diagnose" {
            if r["kind"] != "host" {
                return Err(denied());
            }
            row["binding"] = json!(hash_session_token(&json!(binding(c, w, &r)?).to_string()));
        } else {
            let (revision, before) = desired(c, w, id, 0)?;
            let after = if d.action == "rollback" {
                if revision == 0 {
                    return Err(conflict());
                }
                desired(c, w, id, 1)?.1
            } else {
                let mut updated = before.clone();
                for (k, v) in d.config.as_object().ok_or_else(denied)? {
                    updated[k] = v.clone()
                }
                updated
            };
            row["revision"] = json!(revision);
            row["before"] = before;
            row["after"] = after;
        }
        diff.push(row);
        let deps = many(
            c,
            "WITH RECURSIVE impact(id) AS (SELECT source FROM ws_edges WHERE ws=?1 AND target=?2 AND confirmed=1 UNION SELECT e.source FROM ws_edges e JOIN impact i ON i.id=e.target WHERE e.ws=?1 AND e.confirmed=1 LIMIT 129) SELECT json_object('id',id) FROM impact ORDER BY id",
            params![w, id],
        )?;
        total_dependencies += deps.len();
        if total_dependencies > 128 {
            return Err(bad("Dependency graph exceeds review limit"));
        }
        let mut visible = vec![];
        for dep in deps {
            let other = resource(c, x, w, field(&dep, "id"))?;
            production |= other["environment"] == "production";
            visible.push(json!({"id":other["id"],"name":other["name"],"version":other["version"]}))
        }
        impact.push(json!({"target":id,"dependents":visible,"shared":visible.len()>1}));
    }
    let required = if production {
        p.production_approvals
    } else {
        p.approvals
    };
    Ok((
        json!({"targets":d.targets,"config":d.config,"diff":diff,"impact":impact,"policy_revision":rev,"policy":p,"effect":if d.action=="diagnose"{"read_only_ssh"}else if d.action=="cloud"{"provider_write"}else{"desired_state_only"}}),
        required,
        p.open(),
    ))
}
fn visible(c: &Connection, x: &Access, w: &str, p: &Value) -> AppResult<()> {
    for id in p["targets"].as_array().ok_or_else(denied)? {
        resource(c, x, w, id.as_str().ok_or_else(denied)?)?;
    }
    for m in p["impact"].as_array().ok_or_else(denied)? {
        for d in m["dependents"].as_array().ok_or_else(denied)? {
            resource(c, x, w, field(d, "id"))?;
        }
    }
    Ok(())
}
const SELECT: &str = "SELECT json_object('id',id,'actor',actor,'action',action,'status',status,'request_id',request_id,'plan',json(plan),'version',version,'required',required,'priority',priority,'approvals',(SELECT count(*) FROM ws_reviews WHERE plan_id=p.id AND version=p.version),'created',created,'expires',expires,'result',json(result),'finished',finished) FROM ws_plans p WHERE ws=?1";
pub(super) fn one(c: &Connection, w: &str, id: &str) -> AppResult<Value> {
    many(c, &format!("{SELECT} AND id=?2"), params![w, id])?
        .pop()
        .ok_or_else(denied)
}
pub(super) async fn index(State(st): State<AppState>, a: Actor, Path(w): Path<String>) -> Reply {
    st.db
        .with_conn(move |c| {
            let x = access(c, &a, &w)?;
            if !x.permits("plan.read") {
                return Err(denied());
            }
            let mut data = many(
                c,
                &format!(
                    "{SELECT} AND (?2 OR actor=?3) ORDER BY created DESC,rowid DESC LIMIT 100"
                ),
                params![w, a.session.is_some(), a.name],
            )?;
            data.retain(|v| visible(c, &x, &w, &v["plan"]).is_ok());
            Ok(Json(json!({"items":data})))
        })
        .await
}
pub(super) async fn versions(
    State(st): State<AppState>,
    a: Actor,
    Path((w, id)): Path<(String, String)>,
) -> Reply {
    st.db.with_conn(move|c|{
 let x=access(c,&a,&w)?;if !x.permits("plan.read"){return Err(denied())}
 let r=resource(c,&x,&w,&id)?;
 let versions=many(c,"SELECT json_object('rev',rev,'config',json(config),'created',created,'plan_id',plan_id) FROM ws_versions WHERE ws=? AND resource=? ORDER BY rev DESC LIMIT 100",params![w,id])?;
 let mut drift=Value::Null;
 if x.permits("monitor.read")&&r["kind"]=="host"&&let Some(v)=versions.first(){
 let latest=many(c,"SELECT json_object('cpu',cpu_percent,'ram',mem_used_percent,'disk',disk_max_percent,'sampled_at',sampled_at) FROM host_metrics WHERE host_id=? ORDER BY sampled_at DESC LIMIT 1",[field(&r,"external_id")])?;
 if let Some(sample)=latest.first(){
 let mut checks=json!({});
 for field in ["cpu","ram","disk"]{if let (Some(lim),Some(cur))=(v["config"][field].as_f64(),sample[field].as_f64()){checks[field]=json!({"observed":cur,"limit":lim,"exceeded":cur>lim})}}
 drift=json!({"sampled_at":sample["sampled_at"],"checks":checks})
 }
 }
 Ok(Json(json!({"items":versions,"last_observation":drift})))
 }).await
}
pub(super) async fn propose(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Json(mut d): Json<Proposal>,
) -> Reply {
    if d.action == "diagnose" && d.config["check"] == "system" {
        d.config["check"] = json!("overview")
    }
    validate(&d)?;
    let limits = st.workspace_limits.clone();
    write(
        st,
        a,
        w,
        if d.action == "cloud" {
            "cloud.propose"
        } else {
            "plan.create"
        },
        move |c, a, w| {
            limits.take(&format!("submit:{w}:{}", a.name), 60)?;
            submit(c, a, w, d)
        },
    )
    .await
}
fn submit(c: &Connection, a: &Actor, w: &str, d: Proposal) -> AppResult<Value> {
    validate(&d)?;
    require(
        c,
        a,
        w,
        if d.action == "cloud" {
            "cloud.propose"
        } else {
            "plan.create"
        },
        None,
    )?;
    let x = access(c, a, w)?;
    if !x.permits("inventory.read") || !x.permits("plan.read") {
        return Err(denied());
    }
    let hash = hash_session_token(&json!(d).to_string());
    if let Some((id, old)) = c
        .query_row(
            "SELECT id,request_hash FROM ws_plans WHERE ws=? AND actor=? AND request_id=?",
            params![w, a.name, d.request_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?
    {
        if old != hash {
            return Err(conflict());
        }
        let data = one(c, w, &id)?;
        visible(c, &x, w, &data["plan"])?;
        return Ok(data);
    }
    if c.query_row("SELECT count(*) FROM ws_plans WHERE ws=? AND status IN ('queued','pending_approval','running')",[w],|r|r.get::<_,i64>(0))? >= 128{return Err(AppError::Structured{status:StatusCode::TOO_MANY_REQUESTS, code:"WORKSPACE_QUEUE_FULL".into(),message:"Workspace queue is full".into(),details:Value::Null})}
    let (plan, required, _) = prepare(c, &x, w, &d)?;
    let id = uid();
    let expires = now() + 3600;
    let identity = if let Some(kid) = a.name.strip_prefix("machine:") {
        // Persist a serial and the valid handover deadline, never a bearer digest.
        let (serial, until) = c.query_row(
            "SELECT version,iif(digest=?,expires,overlap_until) FROM ws_keys WHERE ws=? AND id=?",
            params![a.proof, w, kid],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )?;
        json!({"serial":serial,"until":until})
    } else {
        json!({})
    };
    let ver = version(w, &id, &a.name, &plan, &d, expires, &identity);
    c.execute("INSERT INTO ws_plans(id,ws,request_id,actor,action,plan,version,required,priority,status,expires,identity,request_hash) VALUES(?,?,?,?,?,?,?,?,?,'pending_approval',?,?,?)",params![id,w,d.request_id,a.name,d.action,plan.to_string(),ver,required,d.priority,expires,identity.to_string(),hash])?;
    audit(c, a, w, "plan.submit", &id, "pending_approval")?;
    one(c, w, &id)
}
fn version(
    w: &str,
    id: &str,
    actor: &str,
    plan: &Value,
    d: &Proposal,
    expires: i64,
    identity: &Value,
) -> String {
    hash_session_token(&json!([w, id, actor, plan, d, expires, identity]).to_string())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Decision {
    action: String,
    version: String,
    #[serde(default)]
    confirm_external: bool,
}
pub(super) async fn decide(
    State(st): State<AppState>,
    a: Actor,
    Path((w, id)): Path<(String, String)>,
    Json(d): Json<Decision>,
) -> Reply {
    let unlocked_admin = if d.confirm_external
        && d.action == "approve"
        && a.session
            .as_ref()
            .is_some_and(|s| s.identity.role == "admin")
    {
        platform(&st, &a).await?;
        true
    } else {
        false
    };
    let result = write(st, a, w, "plan.read", move |c, a, w| {
        let x = access(c, a, w)?;
        let p = one(c, w, &id)?;
        if d.version != p["version"]
            || !matches!(
                field(&p, "status"),
                "pending_approval" | "queued" | "running"
            )
        {
            return Err(conflict());
        }
        if a.name != p["actor"] && !x.permits("plan.approve") {
            return Err(denied());
        }
        visible(c, &x, w, &p["plan"])?;
        if p["action"] == "cloud" {
            if p["status"] == "running" {
                return Err(conflict());
            }
            if d.action == "approve" {
                if !d.confirm_external {
                    return Err(bad("Confirm provider write explicitly"));
                }
                if p["approvals"].as_i64().unwrap_or(0) + 1
                    >= p["required"].as_i64().ok_or_else(conflict)?
                    && (!unlocked_admin
                        || !x.permits("cloud.manage")
                        || !matches!(x.role.as_str(), "owner" | "admin"))
                {
                    return Err(denied());
                }
            }
        }
        if d.action == "cancel" {
            c.execute(
                "UPDATE ws_plans SET status='cancelled',finished=unixepoch() WHERE id=?",
                [&id],
            )?;
        } else if d.action == "approve" {
            if !x.permits("plan.approve")
                || !x.permits("inventory.read")
                || a.name == p["actor"]
                || a.session.is_none()
            {
                return Err(denied());
            }
            if p["status"] != "pending_approval" {
                return Err(conflict());
            }
            verify(c, w, &p, false)?;
            if c.execute(
                "INSERT OR IGNORE INTO ws_reviews(plan_id,username,version) VALUES(?,?,?)",
                params![id, a.name, d.version],
            )? != 1
            {
                return Err(conflict());
            }
            if p["approvals"].as_i64().unwrap_or(0) + 1
                >= p["required"].as_i64().ok_or_else(conflict)?
            {
                c.execute("UPDATE ws_plans SET status='queued' WHERE id=?", [&id])?;
            }
        } else {
            return Err(bad("Invalid decision"));
        }
        audit(c, a, w, &format!("plan.{}", d.action), &id, "ok")?;
        one(c, w, &id)
    })
    .await?;
    WAKE.notify_one();
    Ok(result)
}
pub(super) fn verify(c: &Connection, w: &str, p: &Value, run: bool) -> AppResult<()> {
    let id = field(p, "id");
    let name = field(p, "actor");
    let plan = &p["plan"];
    let expires = p["expires"].as_i64().ok_or_else(conflict)?;
    if expires <= now() {
        return Err(conflict());
    }
    let identity: Value = serde_json::from_str(&c.query_row(
        "SELECT identity FROM ws_plans WHERE id=? AND ws=?",
        params![id, w],
        |r| r.get::<_, String>(0),
    )?)?;
    let proof = if let Some(k) = name.strip_prefix("machine:") {
        if identity["until"].as_i64().unwrap_or(0) <= now() {
            return Err(denied());
        }
        Some(
            c.query_row(
                "SELECT digest FROM ws_keys WHERE ws=? AND id=? AND version=?",
                params![w, k, identity["serial"].as_i64()],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(denied)?,
        )
    } else {
        None
    };
    let x = access(
        c,
        &Actor {
            name: name.into(),
            session: None,
            proof,
        },
        w,
    )?;
    if !x.permits(if p["action"] == "cloud" {
        "cloud.propose"
    } else {
        "plan.create"
    }) || !x.permits("inventory.read")
        || !x.permits("plan.read")
    {
        return Err(denied());
    }
    let d = Proposal {
        request_id: field(p, "request_id").into(),
        action: field(p, "action").into(),
        priority: p["priority"].as_u64().ok_or_else(conflict)? as u8,
        targets: serde_json::from_value(plan["targets"].clone())?,
        config: plan["config"].clone(),
    };
    validate(&d)?;
    let (check, required, open) = prepare(c, &x, w, &d)?;
    if &check != plan
        || version(w, id, name, plan, &d, expires, &identity) != p["version"]
        || p["required"] != required
        || run && !open
    {
        return Err(conflict());
    }
    let reviewers = c
        .prepare("SELECT username FROM ws_reviews WHERE plan_id=? AND version=?")?
        .query_map(params![id, field(p, "version")], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if run && (reviewers.len() as i64) < required {
        return Err(denied());
    }
    let mut cloud_admin = false;
    for user in reviewers {
        if user == name {
            return Err(denied());
        }
        if p["action"]=="cloud" && c.query_row("SELECT EXISTS(SELECT 1 FROM users u JOIN ws_members m ON m.username=u.username WHERE m.ws=? AND m.username=? AND m.role IN ('owner','admin') AND u.role='admin' AND u.disabled=0 AND m.disabled=0)",params![w,user],|r|r.get::<_,bool>(0))?{
            iam_check(c,w,&user,"cloud.manage",None)?;
            cloud_admin=true;
        }
        let reviewer = access(
            c,
            &Actor {
                name: user,
                session: None,
                proof: None,
            },
            w,
        )?;
        if !reviewer.permits("plan.approve")
            || !reviewer.permits("plan.read")
            || !reviewer.permits("inventory.read")
        {
            return Err(denied());
        }
        visible(c, &reviewer, w, plan)?
    }
    if run && p["action"] == "cloud" && !cloud_admin {
        return Err(denied());
    }
    Ok(())
}

pub(super) fn finish(
    c: &Connection,
    w: &str,
    id: &str,
    status: &str,
    data: Value,
) -> AppResult<()> {
    let count=c.execute("UPDATE ws_plans SET status=?,finished=unixepoch(),result=? WHERE id=? AND ws=? AND status='running'",params![status,data.to_string(),id,w])?;
    if count == 1 {
        records::append(c, "worker", w, "plan.finish", id, status)?;
    }
    Ok(())
}
async fn execute(st: &AppState, w: &str, id: &str) -> AppResult<()> {
    let (ws, key) = (w.to_owned(), id.to_owned());
    let p=st.db.with_conn(move |c|{
 let tx=c.unchecked_transaction()?;
 let p=one(&tx,&ws,&key)?;
 if p["status"]!="running"{return Err(conflict())}
 verify(&tx,&ws,&p,true)?;
 if p["action"]!="diagnose" && p["action"]!="cloud"{
 for d in p["plan"]["diff"].as_array().ok_or_else(conflict)?{
 let res=field(d,"id");
 let rev=d["revision"].as_i64().ok_or_else(conflict)?+1;
 tx.execute("INSERT INTO ws_versions(ws,resource,rev,config,plan_id) VALUES(?,?,?,?,?)",params![ws,res,rev,d["after"].to_string(),key])?;
 if desired(&tx,&ws,res,0)?!=(rev,d["after"].clone()){return Err(conflict())}
 tx.execute("UPDATE ws_resources SET version=version+1,updated=unixepoch() WHERE ws=? AND id=?",params![ws,res])?;
 records::append(&tx,field(&p,"actor"),&ws,"configuration.version",res,"verified")?;
 }
 finish(&tx,&ws,&key,"success",json!({"verified":true,"effect":"desired_state_only","remote_changes":false}))?;
 }
 tx.commit()?;Ok(p)
 }).await?;
    if p["action"] == "cloud" {
        return writes::execute(st, w, id).await;
    }
    if p["action"] != "diagnose" {
        return Ok(());
    }
    let mut steps = vec![];
    for t in p["plan"]["targets"].as_array().ok_or_else(conflict)? {
        let (ws, key, res) = (
            w.to_owned(),
            id.to_owned(),
            t.as_str().ok_or_else(conflict)?.to_owned(),
        );
        let ((kid, g, epoch), host) = st
            .db
            .with_conn(move |c| {
                let p = one(c, &ws, &key)?;
                if p["status"] != "running" {
                    return Err(conflict());
                }
                verify(c, &ws, &p, true)?;
                let h = c.query_row(
                    "SELECT external_id FROM ws_resources WHERE ws=? AND id=? AND kind='host'",
                    params![ws, res],
                    |r| r.get::<_, String>(0),
                )?;
                let b = binding(c, &ws, &json!({"id":res,"external_id":h}))?;
                records::append(
                    c,
                    field(&p, "actor"),
                    &ws,
                    "diagnose.start",
                    &res,
                    "running",
                )?;
                Ok((b, h))
            })
            .await?;
        let start = std::time::Instant::now();
        let command = team::check(
            st,
            kid,
            host,
            field(&p["plan"]["config"], "check"),
            g,
            epoch,
        );
        let (state, result) = match tokio::time::timeout(Duration::from_secs(25), command).await {
            Ok(Ok(v)) if v["exit_code"] == 0 => ("success", v),
            Ok(Ok(v)) => ("failed", v),
            Ok(Err(e)) if e.status_code() == StatusCode::GATEWAY_TIMEOUT => {
                ("timeout", json!({"code":e.code()}))
            }
            Ok(Err(e)) => ("failed", json!({"code":e.code()})),
            Err(_) => ("timeout", json!({"code":"DIAGNOSE_TIMEOUT"})),
        };
        steps.push(
            json!({"id":t,"elapsed_ms":start.elapsed().as_millis(),"status":state,"result":result}),
        );
        let (ws, key, res) = (
            w.to_owned(),
            id.to_owned(),
            t.as_str().ok_or_else(conflict)?.to_owned(),
        );
        let final_step = state != "success"
            || steps.len() == p["plan"]["targets"].as_array().ok_or_else(conflict)?.len();
        let data = json!({"steps":steps,"paused":state!="success"});
        st.db
            .with_conn(move |c| {
                let tx = c.unchecked_transaction()?;
                records::append(&tx, "worker", &ws, "diagnose.finish", &res, state)?;
                if final_step {
                    finish(&tx, &ws, &key, state, data)?
                } else {
                    tx.execute(
                        "UPDATE ws_plans SET result=? WHERE id=? AND ws=? AND status='running'",
                        params![data.to_string(), key, ws],
                    )?;
                }
                tx.commit()?;
                Ok(())
            })
            .await?;
        if final_step {
            break;
        }
    }
    Ok(())
}
pub async fn worker(st: AppState) -> AppResult<()> {
    super::cloud::spawn(st.clone());
    st.db
        .with_conn(|c| {
            let tx = c.unchecked_transaction()?;
            let running = many(
                &tx,
                "SELECT json_object('id',id,'ws',ws) FROM ws_plans WHERE status='running'",
                [],
            )?;
            for v in running {
                let ws = field(&v, "ws");
                let id = field(&v, "id");
                let plan = one(&tx, ws, id)?;
                if plan["action"] == "cloud" {
                    writes::release(&tx, ws, id, plan["result"]["sent"] == true)?;
                }
                tx.execute(
                    "UPDATE ws_plans SET status='unknown',finished=unixepoch() WHERE id=?",
                    [field(&v, "id")],
                )?;
                records::append(
                    &tx,
                    "worker",
                    field(&v, "ws"),
                    "plan.recover",
                    field(&v, "id"),
                    "unknown",
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await?;
    tokio::spawn(async move {
        let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
        loop {
            let Ok(slot) = slots.clone().acquire_owned().await else {
                return;
            };
            let result=st.db.with_conn(|c|{
 let tx=c.unchecked_transaction()?;
 tx.execute("UPDATE ws_plans SET status='timeout',finished=unixepoch() WHERE expires<=unixepoch() AND status IN('pending_approval','queued')",[])?;
 workflow::due(&tx)?;
 let next=tx.query_row("SELECT ws,id FROM ws_plans p WHERE status='queued' AND (unixepoch()/3600)%24>=json_extract(plan,'$.policy.window_start') AND (unixepoch()/3600)%24<json_extract(plan,'$.policy.window_end') AND NOT EXISTS(SELECT 1 FROM ws_plans x WHERE x.status='running' AND x.ws=p.ws) ORDER BY priority DESC,created,rowid LIMIT 1",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).optional()?;
 if let Some((w,id))=&next{
 if tx.execute("UPDATE ws_plans SET status='running' WHERE id=? AND status='queued'",[id])?!=1{return Err(conflict())}
 records::append(&tx,"worker",w,"plan.start",id,"running")?;
 }
 tx.commit()?;Ok(next)
 }).await;
            if let Ok(Some((w, id))) = result {
                let runner = st.clone();
                tokio::spawn(async move {
                    let _slot = slot;
                    if let Err(e) = execute(&runner, &w, &id).await {
                        let code = e.code().to_owned();
                        let _=runner.db.with_conn(move |c|{
 let tx=c.unchecked_transaction()?;
 let prev=one(&tx,&w,&id)?;
 if prev["action"]=="cloud" {
    let sent=prev["result"]["sent"]==true;
    writes::release(&tx,&w,&id,sent)?;
    let status=if sent {"unknown"}else{"failed"};
    records::append(&tx,"worker",&w,"cloud.write",&id,status)?;
    finish(&tx,&w,&id,status,json!({"code":code,"paused":true,"verified":false,"sent":sent}))?;
 }else{
    finish(&tx,&w,&id,"failed",json!({"code":code,"paused":true,"steps":prev["result"]["steps"]}))?;
 }
 tx.commit()?;Ok(())
 }).await;
                    }
                    WAKE.notify_one();
                });
            } else {
                drop(slot);
                if result.is_err() {
                    tracing::warn!("Workspace queue unavailable")
                }
                let _ = tokio::time::timeout(Duration::from_secs(30), WAKE.notified()).await;
            }
        }
    });
    Ok(())
}
