//! The only component allowed to consume an Agent write approval.
use super::runs::{self, conflict, event};
use crate::ai::diagnostics::{self, Program};
use crate::{
    ai::redactor::redact_sensitive as clean,
    db::models::{ActionKind, ActionProposalRecord as Proposal, RiskLevel},
    error::{AppError, AppResult},
    security::auth::UnlockedAuth,
    ssh::{ManagedSshSession, SshPool},
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::sse::{Event, KeepAlive, Sse},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub fn digest(s: &str) -> String {
    blake3::hash(s.as_bytes()).to_hex().to_string()
}
pub fn hash(p: &Proposal, resource: &str) -> String {
    digest(
        &json!([
            p.id,
            p.host_id,
            p.provider_id,
            p.command,
            p.action_kind,
            p.target_path,
            p.config_diff,
            p.new_file_content,
            p.title,
            p.reason,
            p.risk_level,
            p.rollback_plan,
            resource
        ])
        .to_string(),
    )
}
fn host_version(c: &Connection, h: &str) -> AppResult<String> {
    Ok(c.query_row("SELECT json_array(id,name,hostname,port,username,jump_host_id,updated_at,(SELECT fingerprint FROM known_hosts k WHERE k.hostname=hosts.hostname AND k.port=hosts.port)) FROM hosts WHERE id=?",[h],|r|r.get(0))?)
}
fn audit(c: &Connection, p: &Proposal, task: &str, kind: &str, status: &str) -> AppResult<()> {
    c.execute("INSERT INTO audit_logs(timestamp,category,host_id,host_name,action,summary,status,details_json) VALUES(?,?,?,(SELECT name FROM hosts WHERE id=?),?,?,?,?)",
 params![chrono::Utc::now().to_rfc3339(),format!("ai_proposal_{kind}"),p.host_id,p.host_id,p.action_kind.as_str(),clean(&p.title),status,json!({"task_id":task,"proposal_id":p.id}).to_string()])?;
    Ok(())
}
pub fn stage(
    c: &Connection,
    p: &Proposal,
    task: &str,
    call: &str,
    step: i64,
    resource: &str,
    wait: i64,
) -> AppResult<()> {
    // A patch command includes a unique backup filename. Deduplicate the actual
    // change independently of that filename.
    let operation = if p.action_kind == ActionKind::ConfigPatch {
        let original: Value = serde_json::from_str(resource)?;
        digest(&json!([p.host_id, p.target_path, original["sha256"], p.config_diff]).to_string())
    } else {
        digest(
            &json!([
                p.host_id,
                p.command.split_whitespace().collect::<Vec<_>>(),
                p.target_path,
                p.new_file_content
            ])
            .to_string(),
        )
    };
    if c.query_row("SELECT EXISTS(SELECT 1 FROM ai_action_proposals WHERE task_id=? AND (operation=? OR status IN ('rejected','expired','cancelled','unknown','pending','executing')))",params![task,operation],|r|r.get::<_,bool>(0))?{return Err(AppError::Conflict("重复提案或已拒绝的操作".into()))}
    let binding = json!([host_version(c, &p.host_id)?, resource]).to_string();
    c.execute("INSERT INTO ai_action_proposals(id,host_id,provider_id,title,reason,action_kind,command,target_path,config_diff,new_file_content,risk_level,rollback_plan,status,created_at,task_id,call_id,step,expires,payload_hash,resource,operation)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'pending',?,?,?,?,unixepoch()+?,?,?,?)",
 params![p.id,p.host_id,p.provider_id,p.title,p.reason,p.action_kind.as_str(),p.command,p.target_path,p.config_diff,p.new_file_content,p.risk_level.as_str(),p.rollback_plan,p.created_at,task,call,step,wait,hash(p,&binding),binding,operation])?;
    audit(c, p, task, "created", "pending")?;
    event(
        c,
        task,
        "approval.created",
        json!({"approval_id":p.id,"call_id":call,"step":step,"host":p.host_id}),
    )
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-@".contains(&c))
}
fn docker(p: &Proposal) -> Option<(&str, &str)> {
    let args = p.command.split_ascii_whitespace().collect::<Vec<_>>();
    match args.as_slice() {
        ["docker", op @ ("restart" | "start" | "stop"), name] if safe_name(name) => {
            Some((op, name))
        }
        _ => None,
    }
}
async fn container(ssh: &ManagedSshSession, name: &str) -> AppResult<String> {
    if !safe_name(name) {
        return Err(conflict());
    }
    let o = ssh
        .exec_command(
            &format!("docker container inspect --format '{{{{.Id}}}} {{{{.Name}}}}' -- {name}"),
            Duration::from_secs(8),
            256,
        )
        .await?;
    let (id, actual_name) = o.stdout.trim().split_once(' ').ok_or_else(conflict)?;
    if o.exit_code != Some(0)
        || o.truncated
        || id.len() != 64
        || !id.bytes().all(|c| c.is_ascii_hexdigit())
        || !(name == id || name == &id[..12] || actual_name.strip_prefix('/') == Some(name))
    {
        return Err(conflict());
    }
    Ok(id.to_owned())
}
pub async fn prepare(st: &AppState, p: &mut Proposal, patch: &Value) -> AppResult<String> {
    if p.command.len() > 4096
        || p.command.contains(['\r', '\n', '\0'])
        || p.reason.is_empty()
        || p.rollback_plan.is_empty()
        || clean(&serde_json::to_string(p)?) != serde_json::to_string(p)?
    {
        return Err(AppError::BadRequest(
            "提案包含敏感值、缺少回滚方案或命令无效".into(),
        ));
    }
    if p.action_kind == ActionKind::ConfigPatch
        && p.command == "haproxy-config-patch"
        && p.new_file_content.is_none()
    {
        return plan_patch(st, p, patch).await;
    }
    if p.action_kind == ActionKind::ConfigPatch
        || p.new_file_content.is_some()
        || p.target_path.is_some()
        || p.config_diff.is_some()
    {
        return Err(AppError::BadRequest(
            "未经哈希比对及预验证的配置覆盖已阻止".into(),
        ));
    }
    if !matches!(p.risk_level, RiskLevel::Critical) {
        p.risk_level = RiskLevel::High;
    }
    if p.command == "haproxy-master-reload" && p.action_kind == ActionKind::ShellCommand {
        let check = diagnostics::run(st, &p.host_id, "get_haproxy_reload_status", &json!({})).await;
        let state = &check.result_json["data"];
        if !check.ok
            || state["master"]["pid"].as_i64().is_none()
            || state["sha256"].as_str().is_none()
        {
            return Err(conflict());
        }
        p.command = format!(
            "haproxy-master-reload · SIGUSR2 → master PID {}，配置 {} SHA256 {}。可能中断连接，单独核对新工作进程。",
            state["master"]["pid"], state["config"], state["sha256"]
        );
        p.risk_level = RiskLevel::High;
        return Ok(state.to_string());
    }
    if let Some((op, name)) = docker(p) {
        let ssh = st
            .ssh_pool
            .get_or_connect(&p.host_id, &st.db, &st.vault)
            .await?;
        let id = container(&ssh, name).await?;
        let command = format!("docker {op} {id}");
        let mut binding = json!({"name":name,"id":id});
        if op == "restart" && diagnostics::target(&p.host_id, name)["in_container"] == true {
            let check = diagnostics::run(
                st,
                &p.host_id,
                "validate_haproxy_config",
                &json!({"container":name}),
            )
            .await;
            let v = check.result_json;
            if !check.ok
                || v["instance"]["id"] != id
                || v["data"]["validated"] != true
                || !v["data"]["sha256"].is_string()
            {
                return Err(conflict());
            }
            binding["instance"] = v["instance"].clone();
            binding["sha256"] = v["data"]["sha256"].clone();
            p.reason.push_str(&format!(
                " · 重启 {name} 会中断连接，已校验配置 SHA256 {}",
                v["data"]["sha256"]
            ));
        }
        let binding = binding.to_string();
        p.command = command;
        p.action_kind = ActionKind::DockerAction;
        return Ok(binding);
    }
    if p.action_kind == ActionKind::DockerAction || p.command.contains("docker") {
        return Err(AppError::BadRequest(
            "必须使用单一 docker start/stop/restart 和明确的容器".into(),
        ));
    }
    // Enforce the same grammar for review and execution. Do not let a model
    // turn a config change into a shell redirect to bypass the patch guard.
    let words = p.command.split_ascii_whitespace().collect::<Vec<_>>();
    match words.as_slice() {
        ["systemctl", "restart" | "reload" | "start" | "stop", unit] if safe_name(unit) => {
            p.action_kind = ActionKind::ShellCommand;
            Ok(unit.to_string())
        }
        ["sysctl", "-w", pair]
            if pair.split_once('=').is_some_and(|(key, value)| {
                safe_name(key)
                    && !value.is_empty()
                    && value.len() <= 20
                    && value.bytes().all(|v| v.is_ascii_digit())
            }) =>
        {
            p.action_kind = ActionKind::SysctlTune;
            Ok(pair.split_once('=').unwrap().0.to_owned())
        }
        _ => Err(AppError::BadRequest(
            "仅接受单项服务操作、数值 sysctl、容器操作和显式授权的补丁".into(),
        )),
    }
}
pub async fn list_proposals(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Query(q): Query<super::ai::ListQuery>,
) -> AppResult<Json<Vec<Value>>> {
    let actor = auth.session.identity.username;
    let rows=st.db.with_conn(move|c|{
 let mut stmt=c.prepare("SELECT a.id,a.expires,a.task_id,a.call_id,t.status,a.payload_hash,a.step FROM ai_action_proposals a LEFT JOIN ai_tasks t ON t.id=a.task_id WHERE (a.task_id IS NULL OR t.actor=?1) AND (?2 IS NULL OR a.host_id=?2) ORDER BY a.created_at DESC LIMIT ?3")?;
 Ok(stmt.query_map(params![actor,q.host_id,q.limit.unwrap_or(100).clamp(1,500)],|r|Ok((r.get::<_,String>(0)?,json!({"expires":r.get::<_,Option<i64>>(1)?,"task_id":r.get::<_,Option<String>>(2)?,"call_id":r.get::<_,Option<String>>(3)?,"task_status":r.get::<_,Option<String>>(4)?,"payload_hash":r.get::<_,Option<String>>(5)?,"step":r.get::<_,Option<i64>>(6)?}))))?.collect::<Result<Vec<_>,_>>()?)
 }).await?;
    let mut list = Vec::new();
    for (id, extra) in rows {
        if let Some(mut p) = st.db.get_action_proposal(id).await? {
            p.new_file_content = None;
            p.output_log = clean(&p.output_log);
            let mut v = json!(p);
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            list.push(v)
        }
    }
    Ok(Json(list))
}
pub fn decline(c: &Connection, task: &str, id: &str, reason: &str) -> AppResult<()> {
    if c.execute("UPDATE ai_action_proposals SET status=?,decided_at=CURRENT_TIMESTAMP WHERE id=? AND task_id=? AND status='pending'",params![reason,id,task])?!=1{return Err(conflict())}
    event(
        c,
        task,
        &format!("approval.{reason}"),
        json!({"approval_id":id}),
    )?;
    runs::queue(c, task)
}
pub async fn reject_proposal(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Proposal>> {
    let actor = auth.session.identity.username.clone();
    let p = st
        .db
        .get_action_proposal(id.clone())
        .await?
        .ok_or_else(conflict)?;
    st.db.with_conn(move|c|{
 let tx=c.unchecked_transaction()?;
 let task=tx.query_row("SELECT task_id FROM ai_action_proposals a JOIN ai_tasks t ON t.id=a.task_id WHERE a.id=? AND a.expires>unixepoch() AND t.actor=? AND t.status='waiting_approval'",params![p.id,actor],|r|r.get::<_,String>(0)).optional()?.ok_or_else(conflict)?;
 decline(&tx,&task,&p.id,"rejected")?;audit(&tx,&p,&task,"rejected","rejected")?;tx.commit()?;Ok(())
 }).await?;
    runs::wake(st.clone(), auth);
    Ok(Json(
        st.db.get_action_proposal(id).await?.ok_or_else(conflict)?,
    ))
}

struct Claim {
    p: Proposal,
    task: String,
    call: String,
    sid: String,
    execution: String,
    host: String,
    resource: String,
    version: String,
}
pub async fn approve_proposal_stream(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AppResult<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>> {
    if !super::engine::Limits::load().enabled {
        return Err(conflict());
    }
    super::ops::permit(&st, id.clone()).await?;
    let actor = auth.session.identity.username.clone();
    let p = st
        .db
        .get_action_proposal(id.clone())
        .await?
        .ok_or_else(conflict)?;
    let confirmed = headers
        .get("x-opslink-confirm")
        .and_then(|v| v.to_str().ok())
        == Some(&id);
    let claim=st.db.with_conn(move|c|{
 let tx=c.unchecked_transaction()?;
 let (task,call,sid,resource,binding,host)=tx.query_row("SELECT t.id,a.call_id,t.session_id,a.resource,a.payload_hash,h.name FROM ai_action_proposals a JOIN ai_tasks t ON a.task_id=t.id JOIN hosts h ON h.id=a.host_id JOIN ai_sessions s ON s.id=t.session_id WHERE a.id=?1 AND t.actor=?2 AND s.owner=t.actor AND a.status='pending' AND a.expires>unixepoch() AND t.status='waiting_approval' AND t.cancel_requested=0 AND t.checkpoint IS NOT NULL AND EXISTS(SELECT 1 FROM json_each(t.scope) WHERE value=a.host_id) AND NOT EXISTS(SELECT 1 FROM reviews WHERE proposal=a.id AND decision='reject') AND NOT EXISTS(SELECT 1 FROM ai_action_proposals x WHERE x.host_id=a.host_id AND x.status IN ('approved','executing'))",params![id,actor],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?))).optional()?.ok_or_else(conflict)?;
 if matches!(p.risk_level,RiskLevel::High|RiskLevel::Critical)&&!confirmed{return Err(AppError::BadRequest("高风险审批需要二次确认".into()))}
 let version=host_version(&tx,&p.host_id)?;
 let data:Value=serde_json::from_str(&resource)?;
 if hash(&p,&resource)!=binding||data[0]!=version{return Err(AppError::Conflict("主机或审批内容已变化，请重新诊断".into()))}
 if tx.execute("UPDATE ai_action_proposals SET status='approved',decided_at=? WHERE id=? AND status='pending'",params![chrono::Utc::now().to_rfc3339(),id])?!=1{return Err(conflict())}
 let execution=Uuid::new_v4().to_string();
 tx.execute("INSERT INTO ai_action_executions(id,approval_id,status) VALUES(?,?,'queued')",params![execution,id])?;
 tx.execute("UPDATE ai_tasks SET status='executing' WHERE id=?",[&task])?;
 audit(&tx,&p,&task,"approved","approved")?;
 for ev in ["approval.approved","execution.queued"]{event(&tx,&task,ev,json!({"approval_id":id,"execution_id":execution}))?}
 tx.commit()?;Ok(Claim{p,task,call,sid,execution,host,resource:data[1].as_str().unwrap_or_default().to_owned(),version})
 }).await?;
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        let start = Instant::now();
        let mut result = match tokio::time::timeout(
            Duration::from_secs(150),
            execute(&st, &auth, &claim),
        )
        .await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                json!({"status":"failed","error_type":"preflight","stderr":clean(&e.to_string())})
            }
            Err(_) => json!({"status":"unknown","error_type":"timeout","timed_out":true}),
        };
        if result["status"] == "unknown"
            && claim.p.action_kind != ActionKind::ConfigPatch
            && auth.session.identity.unlocked(&st).await
        {
            if let Ok(check) = tokio::time::timeout(
                Duration::from_secs(10),
                verify(&st, &claim.p.host_id, &claim.p.command, &result),
            )
            .await
            {
                result["observed_state"] = check;
            }
        }
        if claim.p.command.starts_with("docker restart ")
            && let Ok(binding) = serde_json::from_str::<Value>(&claim.resource)
            && binding["instance"].is_object()
        {
            result["activation"] = binding;
        }
        let duration = start.elapsed().as_millis();
        let p = &claim.p;
        let finished = chrono::Utc::now();
        let mut record = json!({"execution_id":claim.execution,"approval_id":p.id,"task_id":claim.task,"session_id":claim.sid,"tool_call_id":claim.call,
 "host_id":p.host_id,"host_name":claim.host,"exit_code":null,"started_at":(finished-chrono::Duration::milliseconds(duration as i64)).to_rfc3339(),"finished_at":finished.to_rfc3339(),"duration_ms":duration,"timed_out":false,"truncated":false,"error_type":null,"stdout":"","stderr":"","verification_required":true});
        record
            .as_object_mut()
            .unwrap()
            .append(result.as_object_mut().unwrap());
        record["output_hash"] = json!(digest(
            &json!([record["stdout"], record["stderr"]]).to_string()
        ));
        let mut committed = false;
        for ms in [0, 100, 400] {
            if ms != 0 {
                tokio::time::sleep(Duration::from_millis(ms)).await
            }
            if persist(&st, &claim, record.clone()).await.is_ok() {
                committed = true;
                break;
            }
        }
        if !committed {
            tracing::error!(execution=%claim.execution,"result not committed, intervention required");
            let _ = tx.try_send(
                json!({"type":"done","status":"unknown","error":"结果未能持久化，请人工核查"}),
            );
            return;
        }
        runs::wake(st.clone(), auth);
        for stream in ["stdout", "stderr"] {
            if let Some(data) = record[stream].as_str().filter(|s| !s.is_empty()) {
                let _ = tx.try_send(json!({"type":"output","stream":stream,"data":data}));
            }
        }
        let updated = st.db.get_action_proposal(p.id.clone()).await.ok().flatten();
        let _=tx.try_send(json!({"type":"done","status":record["status"],"exit_code":record["exit_code"],"proposal":updated,"execution":record}));
    });
    Ok(
        Sse::new(futures_util::stream::unfold(rx, |mut r| async move {
            r.recv()
                .await
                .map(|v| (Ok(Event::default().data(v.to_string())), r))
        }))
        .keep_alive(KeepAlive::default()),
    )
}

async fn execute(st: &AppState, auth: &UnlockedAuth, k: &Claim) -> AppResult<Value> {
    let pool = SshPool::new();
    let ssh = pool.get_or_connect(&k.p.host_id, &st.db, &st.vault).await?;
    if let Some((_, id)) = docker(&k.p) {
        let binding: Value = serde_json::from_str(&k.resource)?;
        let name = binding["name"].as_str().ok_or_else(conflict)?;
        if binding["instance"].is_object() {
            let check = diagnostics::run(
                st,
                &k.p.host_id,
                "validate_haproxy_config",
                &json!({"container":name}),
            )
            .await;
            if !check.ok
                || check.result_json["instance"] != binding["instance"]
                || check.result_json["data"]["sha256"] != binding["sha256"]
            {
                return Err(conflict());
            }
        }
        if id != binding["id"] || container(&ssh, name).await? != id {
            return Err(conflict());
        }
    }
    if !auth.session.identity.unlocked(st).await {
        return Err(AppError::VaultLocked);
    }
    let (id, task, h, version, ex) = (
        k.p.id.clone(),
        k.task.clone(),
        k.p.host_id.clone(),
        k.version.clone(),
        k.execution.clone(),
    );
    st.db.with_conn(move|c|{
 let tx=c.unchecked_transaction()?;
 if host_version(&tx,&h)?!=version || tx.execute("UPDATE ai_action_proposals SET status='executing' WHERE id=? AND status='approved' AND expires>unixepoch() AND EXISTS(SELECT 1 FROM ai_tasks WHERE id=? AND status='executing' AND cancel_requested=0)",params![id,task])?!=1{return Err(conflict())}
 tx.execute("UPDATE ai_action_executions SET status='executing' WHERE id=?",[&ex])?;
 event(&tx,&task,"execution.started",json!({"execution_id":ex,"approval_id":id}))?;tx.commit()?;Ok(())
 }).await?;
    if k.p.command.starts_with("haproxy-master-reload · ")
        && k.p.action_kind == ActionKind::ShellCommand
    {
        let expected: Value = serde_json::from_str(&k.resource)?;
        let target = diagnostics::target(&k.p.host_id, "@host");
        if !diagnostics::enabled()
            || target["allow_reload"] != true
            || target["config"] != expected["config"]
            || target["socket"] != expected["socket"]
        {
            return Err(conflict());
        }
        let result = diagnostics::invoke(
            &ssh,
            json!({"target":target,"expected":expected}),
            Program::Reload,
        )
        .await;
        return Ok(match result {
            Ok(v) if matches!(v["status"].as_str(), Some("failed" | "unknown")) => v,
            Ok(v)
                if v["status"] == "succeeded"
                    && v["prior"] == expected
                    && v["signal_sent"] == true =>
            {
                v
            }
            _ => json!({"status":"unknown","error_type":"reload_interrupted"}),
        });
    }
    if k.p.action_kind == ActionKind::ConfigPatch {
        let binding: Value = serde_json::from_str(&k.resource)?;
        let target = crate::ai::diagnostics::target(
            &k.p.host_id,
            binding["container"].as_str().ok_or_else(conflict)?,
        );
        if !crate::ai::diagnostics::enabled()
            || target["config"] != binding["path"]
            || target["allow_patch"] != true
        {
            return Err(conflict());
        }
        if let Some(expected) = binding["container_id"].as_str() {
            let name = binding["container"].as_str().ok_or_else(conflict)?;
            if container(&ssh, name).await? != expected {
                return Err(conflict());
            }
        }
        let instance = &binding["instance"];
        if (target["in_container"] == true) != instance.is_object()
            || (instance.is_object()
                && diagnostics::identity(&ssh, binding["container"].as_str().ok_or_else(conflict)?)
                    .await?
                    != *instance)
        {
            return Err(conflict());
        }
        let mut result = diagnostics::invoke_in(
            &ssh,
            binding.clone(),
            Program::Patch,
            instance["id"].as_str(),
        )
        .await
        .unwrap_or_else(|_| json!({"status":"unknown","error_type":"patch_interrupted"}));
        if !matches!(
            result["status"].as_str(),
            Some("succeeded" | "failed" | "unknown")
        ) {
            return Ok(json!({"status":"unknown","error_type":"patch_invalid_response"}));
        }
        result["container"] = binding["container"].clone();
        if result["status"] == "succeeded" {
            result["rollback_patch"] = json!({"container":binding["container"],"line":binding["line"],"before":binding["after"],"after":binding["before"],"sha256":result["new_hash"]});
        }
        return Ok(result);
    }
    // No error after dispatch can prove that the remote process didn't start.
    let output = ssh
        .exec_command(&k.p.command, Duration::from_secs(120), 32768)
        .await;
    let o = match output {
        Ok(o) => o,
        Err(e) => {
            return Ok(
                json!({"status":"unknown","error_type":"ssh_interrupted","timed_out":e.to_string().contains("timed out")}),
            );
        }
    };
    let (status, kind) = match o.exit_code {
        Some(0) => ("succeeded", None),
        Some(_) => ("failed", Some("nonzero_exit")),
        None => ("unknown", Some("missing_exit_status")),
    };
    Ok(
        json!({"status":status,"error_type":kind,"exit_code":o.exit_code,"stdout":clean(&o.stdout),"stderr":clean(&o.stderr),"truncated":o.truncated}),
    )
}
async fn persist(st: &AppState, k: &Claim, result: Value) -> AppResult<()> {
    let p = k.p.clone();
    let task = k.task.clone();
    let ex = k.execution.clone();
    st.db.with_conn(move|c|{
 let tx=c.unchecked_transaction()?;
 let status=result["status"].as_str().ok_or_else(conflict)?;
 let log=format!("{}{}",result["stdout"].as_str().unwrap_or(""),result["stderr"].as_str().unwrap_or(""));
 if tx.execute("UPDATE ai_action_proposals SET status=?,exit_code=?,output_log=?,completed_at=? WHERE id=? AND status IN ('approved','executing')",params![status,result["exit_code"].as_i64(),log,chrono::Utc::now().to_rfc3339(),p.id])?!=1{return Err(conflict())}
 if tx.execute("UPDATE ai_action_executions SET status=?,finished=unixepoch(),result=? WHERE id=? AND status IN ('queued','executing')",params![status,result.to_string(),ex])?!=1{return Err(conflict())}
 event(&tx,&task,&format!("execution.{status}"),json!({"approval_id":p.id,"execution_id":ex,"exit_code":result["exit_code"]}))?;
 audit(&tx,&p,&task,"executed",status)?;
 if status=="unknown"{
 tx.execute("UPDATE ai_tasks SET status='execution_unknown',reason='缺少可靠的退出状态，请只读核查，禁止重放' WHERE id=?",[task])?;
 }else if tx.query_row("SELECT cancel_requested FROM ai_tasks WHERE id=?",[&task],|r|r.get::<_,bool>(0))?{runs::cancelled(&tx,&task)?}
 else{runs::queue(&tx,&task)?}
 tx.commit()?;Ok(())
 }).await
}

pub async fn verify(st: &AppState, h: &str, cmd: &str, result: &Value) -> Value {
    if result["activation"].is_object() {
        let old = &result["activation"];
        for delay in [500, 1000, 2000] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            let check = diagnostics::run(
                st,
                h,
                "validate_haproxy_config",
                &json!({"container":old["name"]}),
            )
            .await;
            let v = &check.result_json;
            if check.ok
                && v["instance"]["id"] == old["id"]
                && v["instance"]["started"] != old["instance"]["started"]
                && v["data"]["sha256"] == old["sha256"]
                && matches!(v["instance"]["health"].as_str(), Some("healthy" | "none"))
            {
                return json!({"passed":true,"scope":"container_and_config","instance":v["instance"],"check":"同一容器已重新启动，配置校验和哈希比对通过，业务指标需单独核验"});
            }
        }
        return json!({"passed":false,"check":"未确认启动时间、容器状态及配置哈希一致"});
    }
    if result["signal_sent"] == true {
        let old = &result["prior"];
        for delay in [400, 800, 1600] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            let status = diagnostics::run(st, h, "get_haproxy_reload_status", &json!({})).await;
            let now = &status.result_json["data"];
            if status.ok
                && now["master"] == old["master"]
                && now["worker"] != old["worker"]
                && now["sha256"] == old["sha256"]
            {
                let health = diagnostics::run(st, h, "get_haproxy_memory", &json!({})).await;
                if health.ok
                    && health.result_json["data"]["identity"] == now["worker"]
                    && health.result_json["data"]["health"] == "healthy"
                {
                    return json!({"passed":true,"scope":"worker_and_listeners","check":"HAProxy 新工作进程、监听和配置摘要已核对","worker":now["worker"]});
                }
            }
        }
        return json!({"passed":false,"check":"尚未确认相同主进程已加载新配置并产生健康工作进程"});
    }
    if let Some(hash) = result["new_hash"].as_str() {
        let mut args = json!({});
        if result["container"] != "@host" {
            args["container"] = result["container"].clone()
        }
        let check = crate::ai::diagnostics::run(st, h, "validate_haproxy_config", &args).await;
        return json!({"passed":false,"check":"haproxy -c","config_valid":check.ok&&check.result_json["data"]["sha256"]==hash,"scope":"disk_only","reload_approval_required":true,"business_verified":false});
    }
    let args = cmd.split_ascii_whitespace().collect::<Vec<_>>();
    let (check, expected) = match args.as_slice() {
        ["sysctl", "-w", pair]
            if pair
                .split_once('=')
                .is_some_and(|(k, v)| safe_name(k) && safe_name(v)) =>
        {
            let (key, v) = pair.split_once('=').unwrap();
            (format!("sysctl -n {key}"), v.to_owned())
        }
        ["systemctl", "restart" | "reload" | "start", unit] if safe_name(unit) => {
            (format!("systemctl is-active -- {unit}"), "active".into())
        }
        ["docker", op @ ("restart" | "start" | "stop"), id] if safe_name(id) => (
            format!("docker container inspect --format '{{{{.State.Running}}}}' -- {id}"),
            (*op != "stop").to_string(),
        ),
        _ => {
            return json!({"passed":false,"status":"manual_check_required","scope":"未配置此操作的独立验收条件"});
        }
    };
    let observed = async {
        let ssh = st.ssh_pool.get_or_connect(h, &st.db, &st.vault).await?;
        ssh.exec_command(&check, Duration::from_secs(8), 2048).await
    }
    .await;
    match observed {
        Ok(o) => {
            json!({"passed":o.exit_code==Some(0)&&!o.truncated&&o.stdout.trim()==expected,"scope":"resource_state","check":check,"exit_code":o.exit_code,"expected":expected,"observed":clean(&o.stdout),"sampled_at":chrono::Utc::now().to_rfc3339()})
        }
        Err(_) => json!({"passed":false,"check":check,"status":"unavailable"}),
    }
}

async fn plan_patch(st: &AppState, p: &mut Proposal, patch: &Value) -> AppResult<String> {
    use crate::ai::diagnostics::{enabled, run, target};
    let name = patch["container"].as_str().unwrap_or("@host");
    let configured = target(&p.host_id, name);
    if !enabled() || configured["allow_patch"] != true {
        return Err(AppError::BadRequest("未授权该配置目标".into()));
    }
    let path = configured["config"]
        .as_str()
        .filter(|s| {
            s.starts_with('/')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        })
        .ok_or_else(conflict)?;
    let before = patch["before"].as_str().ok_or_else(conflict)?;
    let after = patch["after"].as_str().ok_or_else(conflict)?;
    let line = patch["line"].as_u64().ok_or_else(conflict)?;
    let pattern=regex::Regex::new(r"^([ \t]*(?:maxconn|nbthread|tune\.(?:bufsize|maxrewrite)|timeout (?:client|server|connect))[ \t]+)[1-9][0-9]{0,8}[smh]?$").unwrap();
    if before == after
        || before.len() > 250
        || after.len() > 250
        || !pattern.is_match(before)
        || !pattern.is_match(after)
        || pattern.captures(before).unwrap()[1] != pattern.captures(after).unwrap()[1]
    {
        return Err(AppError::BadRequest("仅允许单行数值变更".into()));
    }
    let args = if name == "@host" {
        json!({})
    } else {
        json!({"container":name})
    };
    let original = run(st, &p.host_id, "get_haproxy_config_summary", &args).await;
    let data = &original.result_json["data"];
    if !original.ok
        || data["sha256"] != patch["sha256"]
        || !data["settings"]
            .as_array()
            .is_some_and(|a| a.contains(&json!([line, before])))
    {
        return Err(AppError::BadRequest("配置已变化，需重新诊断".into()));
    }
    let container_id = if name == "@host" {
        None
    } else {
        let ssh = st
            .ssh_pool
            .get_or_connect(&p.host_id, &st.db, &st.vault)
            .await?;
        Some(container(&ssh, name).await?)
    };
    let instance = &original.result_json["instance"];
    if configured["in_container"] == true {
        if !instance.is_object() || instance["id"] != json!(container_id) {
            return Err(conflict());
        }
        p.reason
            .push_str(&format!(" · 容器 {name} {}", instance["id"]));
    }
    p.target_path = Some(path.to_owned());
    p.config_diff = Some(format!(
        "--- {path}\n+++ {path}\n@@ -{line},1 +{line},1 @@\n-{before}\n+{after}"
    ));
    p.command = format!(
        "SHA256 {} · 同目录创建候选文件 → haproxy -c -f <候选文件> → 备份 {path}.opslink.{}.bak → 原子替换 {path}。不含重载。",
        data["sha256"].as_str().ok_or_else(conflict)?,
        p.id
    );
    p.risk_level = RiskLevel::High;
    p.rollback_plan =
        format!("重新比对文件 SHA256，单独审批反向补丁，将第 {line} 行恢复为 {before}。");
    Ok(json!({"container":name,"container_id":container_id,"instance":instance,"id":p.id,"path":path,"sha256":data["sha256"],"line":line,"before":before,"after":after}).to_string())
}
