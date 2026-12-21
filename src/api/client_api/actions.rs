use super::*;
use crate::{ai::redactor::redact_sensitive, monitor::docker};
use catalog::arg;
use std::time::Duration;
static CHANGED: tokio::sync::Notify = tokio::sync::Notify::const_new();
pub(super) fn notify() {
    CHANGED.notify_waiters()
}
static WORKERS: Semaphore = Semaphore::const_new(4);

struct Request {
    id: String,
    kid: String,
    generation: i64,
    serial: i64,
    priority: u8,
    svc: bool,
    host: String,
    tool: String,
    stamp: String,
    digest: String,
    payload: String,
    mode: String,
    turbo_until: Option<i64>,
}
fn digest(op: &str, args: &Value) -> String {
    hash_session_token(&json!([op, args]).to_string())
}
fn find(c: &Connection, id: &str) -> AppResult<Request> {
    c.query_row("SELECT id,key_id,host_id,tool,stamp,digest,payload,mode,generation,svc,coalesce(a.serial,0),coalesce(a.priority,1) FROM client_requests r LEFT JOIN client_admissions a ON a.task_id=r.id WHERE id=? AND status='pending' AND created>unixepoch()-600",[id],|r|Ok(Request{id:r.get(0)?,kid:r.get(1)?,host:r.get(2)?,tool:r.get(3)?,stamp:r.get(4)?,digest:r.get(5)?,payload:r.get(6)?,mode:r.get(7)?,generation:r.get(8)?,svc:r.get(9)?,serial:r.get(10)?,priority:r.get(11)?,turbo_until:None})).optional()?.ok_or_else(stale)
}
pub(super) async fn status(st: &AppState, k: &Key, request_id: &str) -> AppResult<Value> {
    report(st, &k.id, request_id, Some(k)).await
}
// Listen before the first read to avoid losing a fast completion. Wakeups are hints,
// never authorization. Only the request belonging to this key can be returned.
pub(super) async fn wait(st: &AppState, k: &Key, request_id: &str) -> AppResult<Value> {
    let end = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        let notified = CHANGED.notified();
        let current = status(st, k, request_id).await?;
        if !matches!(current["status"].as_str(), Some("pending" | "running")) {
            return Ok(current);
        }
        if tokio::time::timeout_at(end, notified).await.is_err() {
            return status(st, k, request_id).await;
        }
    }
}
pub(super) async fn report(
    st: &AppState,
    key: &str,
    request_id: &str,
    client: Option<&Key>,
) -> AppResult<Value> {
    let kid = key.to_string();
    let rid = request_id.to_owned();
    let (id,h,tool,status,created,result,mode,finished,phase,svc,wait_ms,child,generation,priority)=st.db.with_conn(move|c|{
  c.prepare_cached("DELETE FROM client_previous WHERE key_id=? AND valid_until<=unixepoch()")?.execute([&kid])?;
  c.prepare_cached("UPDATE client_requests SET status='expired',finished=unixepoch(),payload='' WHERE key_id=? AND request_id=? AND status='pending' AND created<=unixepoch()-600")?.execute(params![kid,rid])?;
  c.query_row("SELECT id,host_id,tool,status,created,CASE WHEN finished>=unixepoch()-86400 THEN result END,mode,finished,phase,svc,wait_ms,child_job,generation,coalesce(a.priority,1) FROM client_requests r LEFT JOIN client_admissions a ON a.task_id=r.id WHERE r.key_id=? AND request_id=?",params![kid,rid],
    |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,i64>(4)?,r.get::<_,Option<String>>(5)?,r.get::<_,String>(6)?,r.get::<_,Option<i64>>(7)?,r.get::<_,Option<String>>(8)?,r.get::<_,bool>(9)?,r.get::<_,Option<i64>>(10)?,r.get::<_,Option<i64>>(11)?,r.get::<_,i64>(12)?,r.get::<_,u8>(13)?))).optional()?.ok_or_else(||AppError::NotFound("No such request for this key".into()))
 }).await?;
    if client.is_some_and(|k| !k.host(&h) || !catalog::allowed(k, &tool)) {
        return Err(denied());
    }
    let mut out = json!({"id":id,"key_id":key,"phase":phase,"svc":svc,"priority":priority,"queue_ms":wait_ms,"child_job":child,"request_id":request_id,"host_id":h,"tool":tool,"status":status,"created":created,"mode":mode,"finished":finished});
    out["state"] = policy::state(&out);
    out["untrusted"] = json!(true);
    if status == "pending" {
        out["expires_at"] = json!(created + 600);
        out["next"] = json!(
            "Await approval in OpsLink. Use request_wait with the same request_id. Do not resubmit."
        );
    } else if status == "running" {
        out["next"] = json!("Use request_wait with the same request_id. Do not resubmit.");
    } else if status == "unknown" {
        out["next"] = json!("Verify the remote outcome before considering any new command.");
    }
    if let Some(cipher) = result {
        // An old generation can still prevent duplicate submissions, never disclose its output.
        out["result_locked"] = json!(true);
        if let Some(envelope) = cipher.strip_prefix("out1:") {
            if client.is_none_or(|k| k.generation == generation)
                && let Ok(Some(secret)) =
                    crate::security::unattended::output_key(st, key, &h, &id, false).await
                && let Ok(plain) = crate::security::vault::VaultManager::service(secret.clone())
                    .decrypt(format!("client-result:{id}").as_bytes(), envelope)
                    .await
                && let Ok(Some(active)) =
                    crate::security::unattended::output_key(st, key, &h, &id, false).await
                && bool::from(subtle::ConstantTimeEq::ct_eq(&active[..], &secret[..]))
            {
                out["result"] = serde_json::from_str(&plain)?;
                out["result_locked"] = json!(false);
            }
            return Ok(out);
        }
        if client.is_none_or(|k| k.generation == generation)
            && let Ok(scope) = policy::for_record(st, &out).await
            && let Some(auth_epoch) = scope.vault.epoch().await
            && let Ok(plain) = scope
                .vault
                .decrypt(format!("client-result:{id}").as_bytes(), &cipher)
                .await
        {
            if svc {
                if crate::security::unattended::verify(&scope, key, &h, &auth_epoch)
                    .await
                    .is_err()
                {
                    return Ok(out);
                }
            } else if st.vault.epoch().await.as_ref() != Some(&auth_epoch) {
                return Ok(out);
            }
            out["result"] = serde_json::from_str(&plain)?;
            out["result_locked"] = json!(false);
        }
    }
    Ok(out)
}
pub(super) async fn previous(
    st: &AppState,
    k: &Key,
    op: &str,
    args: &Value,
) -> AppResult<Option<Value>> {
    let id = k.id.clone();
    let req = arg(args, "request_id").to_owned();
    let found = st
        .db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT digest FROM client_requests WHERE key_id=? AND request_id=?",
                params![id, req],
                |r| r.get::<_, String>(0),
            )
            .optional()?)
        })
        .await?;
    if let Some(old) = found {
        if old != digest(op, args) {
            return Err(stale());
        }
        return Ok(Some(status(st, k, arg(args, "request_id")).await?));
    }
    Ok(None)
}
pub(super) async fn submit(st: &AppState, k: &Key, op: &str, args: Value) -> AppResult<Value> {
    st.vault.ensure_unlocked().await?;
    let host = arg(&args, "host_id").to_string();
    let req = arg(&args, "request_id").to_string();

    let mut stamp = catalog::target(st, &host).await?;
    if op == "terminal_send" {
        let grant = st
            .collab_terminals
            .control_grant(&k.owner, &host, arg(&args, "terminal_id"))
            .await?;
        stamp.push_str(&format!(":{grant}"));
    }
    let id = Uuid::new_v4().to_string();
    let payload = st
        .vault
        .encrypt_background(format!("client:{id}").as_bytes(), &args.to_string())
        .await?;
    let new_id = id.clone();
    let initial_turbo = k.turbo_until;
    let kid = k.id.clone();
    let op = op.to_owned();
    let r = req.clone();
    let state = st.clone();
    let epoch = st.vault.epoch().await.ok_or(AppError::VaultLocked)?;
    let initial_epoch = epoch.clone();
    let generation = k.generation;
    let serial = k.serial;
    let svc = epoch.starts_with("svc-");
    // The request and its worker are claimed atomically, independent of the caller's socket.
    tokio::spawn(async move {
    let acquired=state.db.with_conn(move|c|{
  let tx=c.unchecked_transaction()?;
  let key=current(&tx,&kid,generation,serial)?;
  if key.generation!=generation{return Err(unauthorized())}
  catalog::check_write(&key,&op,&args)?;
  let hash=digest(&op,&args);
  if let Some(prev)=tx.query_row("SELECT digest FROM client_requests WHERE key_id=? AND request_id=?",params![kid,r],|r|r.get::<_,String>(0)).optional()?{
   return if prev==hash{Ok(None)}else{Err(stale())}
  }
  cleanup(&tx)?;
  let n:i64=tx.query_row("SELECT count(*) FROM client_requests WHERE key_id=? AND (status IN ('pending','running') OR created>=unixepoch()-60)",[&kid],|r|r.get(0))?;
  if n>=16 || tx.query_row("SELECT count(*) FROM client_requests WHERE status='running' OR (host_id=? AND status='pending')",[&host],|r|r.get::<_,i64>(0))?>=64{return Err(limit())}
  if tx.query_row("SELECT count(*) FROM client_requests WHERE host_id=? AND status='running'",[&host],|r|r.get::<_,i64>(0))?>=8{return Err(limit())}
  // A request begun before Turbo was enabled remains subject to approval.
  let mode=if key.direct {"direct"} else if key.turbo_until.is_some() && key.turbo_until==initial_turbo && key.turbo_epoch.as_ref()==Some(&initial_epoch) {"turbo"} else {"approval"};
  tx.execute("INSERT INTO client_requests(id,key_id,request_id,host_id,tool,digest,stamp,payload,status,mode,generation,svc) VALUES(?,?,?,?,?,?,?,?,'pending',?,?,?)",params![new_id,kid,r,host,op,hash,stamp,payload,mode,generation,svc])?;
  tx.execute("INSERT INTO client_output_links(task_id,grant_id)
    SELECT ?,grant_id FROM client_result_grants WHERE key_id=? AND host_id=?",params![new_id,kid,host])?;
  tx.execute("INSERT INTO client_admissions(task_id,serial,priority) VALUES(?,?,?)",params![new_id,serial,key.access.priority])?;
  let task=if mode!="approval"{

    let req=claim(&tx,&new_id,&key.owner,true)?;
    Some(req)
  }else{
    audit(&tx,&kid,&key.owner,&op,Some(&host),"pending")?;
    None
  };
  tx.commit()?;Ok(task)
 }).await?;
    if let Some(request)=acquired{worker(state,request,epoch);}
    Ok::<_,AppError>(())
    }).await.map_err(|_|stale())??;
    status(st, k, &req).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Decision {
    approve: bool,
}
pub(super) async fn decide(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(choice): Json<Decision>,
) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username;
    if choice.approve {
        let admin_epoch = auth.session.identity.grant.ok_or(AppError::VaultLocked)?;
        if st.vault.epoch().await.as_deref() != Some(&admin_epoch) {
            return Err(AppError::VaultLocked);
        }
        let request_id = id.clone();
        let original = st.db.with_conn(move |c| find(c, &request_id)).await?;
        let st = if catalog::uses_ssh(&original.tool) {
            crate::security::unattended::scope(&st, &original.kid, &original.host).await?
        } else {
            st
        };
        let epoch = st.vault.epoch().await.ok_or(AppError::VaultLocked)?;
        if epoch.starts_with("svc-") != original.svc || (!original.svc && admin_epoch != epoch) {
            return Err(stale());
        }
        let plain = st
            .vault
            .decrypt(format!("client:{id}").as_bytes(), &original.payload)
            .await?;
        let proposal: Value = serde_json::from_str(&plain)?;
        if digest(&original.tool, &proposal) != original.digest {
            return Err(stale());
        }
        if let Some(cmd) = proposal["command"].as_str()
            && redact_sensitive(cmd) != cmd
        {
            return Err(bad("Remove embedded credentials before approval"));
        }
        tokio::spawn(async move {
            let request = st
                .db
                .with_conn(move |c| {
                    let tx = c.unchecked_transaction()?;
                    let req = claim(&tx, &id, &owner, false)?;
                    tx.commit()?;
                    Ok(req)
                })
                .await?;
            worker(st, request, epoch);
            Ok::<_, AppError>(())
        })
        .await
        .map_err(|_| stale())??;
        Ok(Json(json!({"status":"running"})))
    } else {
        st.db.with_conn(move|c|{
    let tx=c.unchecked_transaction()?;
    let req=find(&tx,&id)?;
    if active(&tx,&req.kid)?.owner!=owner{return Err(denied())}
    tx.execute("UPDATE client_requests SET status='rejected',finished=unixepoch(),payload='' WHERE id=? AND status='pending'",[id])?;
    audit(&tx,&req.kid,&owner,&req.tool,Some(&req.host),"rejected")?;
    tx.commit()?;Ok(())
   }).await?;
        CHANGED.notify_waiters();
        Ok(Json(json!({"status":"rejected"})))
    }
}
fn claim(tx: &Connection, id: &str, owner: &str, direct: bool) -> AppResult<Request> {
    let mut r = find(tx, id)?;
    let key = current(tx, &r.kid, r.generation, r.serial)?;
    let authorized = match r.mode.as_str() {
        "direct" => direct && key.direct,
        "turbo" => direct && key.turbo_until.is_some(),
        "approval" => !direct && !key.direct,
        _ => false,
    };
    r.turbo_until = key.turbo_until;
    if r.generation != key.generation
        || owner != key.owner
        || !key.host(&r.host)
        || !catalog::allowed(&key, &r.tool)
        || !authorized
    {
        return Err(denied());
    }
    if tx.query_row(
        "SELECT count(*) FROM client_requests WHERE status='running' AND host_id=?",
        [&r.host],
        |row| row.get::<_, i64>(0),
    )? >= 8
        || tx.query_row(
            "SELECT count(*) FROM client_requests WHERE status='running'",
            [],
            |row| row.get::<_, i64>(0),
        )? >= 64
    {
        return Err(limit());
    }
    if tx.execute("UPDATE client_requests SET status='running',phase='queued',started=unixepoch(),payload='' WHERE id=? AND status='pending'",[id])?!=1{return Err(stale());}
    audit(
        tx,
        &key.id,
        owner,
        &r.tool,
        Some(&r.host),
        if direct { &r.mode } else { "approved" },
    )?;
    Ok(r)
}

fn worker(st: AppState, req: Request, epoch: String) {
    let ticket = st.client_traffic.join(&req.host, req.priority);
    tokio::spawn(async move {
        let start = Instant::now();
        let permits = tokio::time::timeout(Duration::from_secs(60), async {
            ticket.enter().await;
            WORKERS.acquire().await.ok()
        })
        .await;
        let id = req.id.clone();
        let timeout = !matches!(permits, Ok(Some(_)));
        let claimed=st.db.with_conn(move|c|{
            let tx=c.unchecked_transaction()?;
            tx.execute("DELETE FROM client_previous WHERE valid_until<=unixepoch()",[])?;
            let n=tx.execute("UPDATE client_requests SET phase=CASE WHEN ?1 THEN 'timeout' ELSE NULL END,wait_ms=?2,started=unixepoch(),
                status=CASE WHEN ?1 THEN 'failed' ELSE 'running' END, finished=CASE WHEN ?1 THEN unixepoch() END
                WHERE id=?3 AND status='running' AND phase='queued'",params![timeout,start.elapsed().as_millis() as i64,id])?;
            if n==1 && timeout {
                let (key,owner,host,tool):(String,String,String,String)=tx.query_row(
                    "SELECT r.key_id,k.owner,r.host_id,r.tool FROM client_requests r JOIN client_keys k ON k.id=r.key_id WHERE r.id=?",
                    [&id],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?;
                audit(&tx,&key,&owner,&tool,Some(&host),"queue_timeout")?;
            }
            tx.commit()?;
            Ok(n==1)
        }).await;
        notify();
        if !matches!(claimed, Ok(true)) || timeout {
            return;
        }
        let _permits = permits;
        let (mut status, report) = match tokio::time::timeout(
            Duration::from_secs(match req.tool.as_str() {
                "compose_action" => 330,
                "service_deploy" => 1140,
                "postgres_action" => 980,
                _ => 48,
            }),
            run(&st, &req, &epoch),
        )
        .await
        {
            Ok(Ok(v)) => {
                let outcome = match v.get("exit_code") {
                    _ if v["outcome"] == "unknown" => "unknown",
                    _ if v["outcome"] == "failed" => "failed",
                    Some(Value::Null) => "unknown",
                    Some(n) if n != 0 => "failed",
                    _ => "success",
                };
                (outcome, v)
            }
            Err(_) => (
                "timeout",
                json!({"error":"TIMEOUT","outcome":"unknown","message":"Verify remote state. Never retry automatically."}),
            ),
            Ok(Err(AppError::Ssh(reason))) if reason.contains("timed out") => (
                "timeout",
                json!({"error":"TIMEOUT","outcome":"unknown","message":"Verify the remote outcome before any further operation."}),
            ),
            Ok(Err(AppError::Ssh(_))) => (
                "unknown",
                json!({"message":"Connection closed or operation timed out. Verify manually before retrying."}),
            ),
            Ok(Err(e)) => (
                "failed",
                json!({"error":e.code(),"message":"Check permissions, vault, terminal and host fingerprint."}),
            ),
        };
        let aad = format!("client-result:{}", req.id);
        let plaintext = zeroize::Zeroizing::new(report.to_string());
        let encoded =
            match crate::security::unattended::output_key(&st, &req.kid, &req.host, &req.id, true)
                .await
            {
                Ok(Some(secret)) => crate::security::vault::VaultManager::service(secret)
                    .encrypt_background(aad.as_bytes(), &plaintext)
                    .await
                    .ok()
                    .map(|s| format!("out1:{s}")),
                Ok(None) => st
                    .vault
                    .encrypt_background(aad.as_bytes(), &plaintext)
                    .await
                    .ok(),
                Err(_) => None,
            };
        if encoded.is_none() && status == "success" {
            status = "unknown";
        }
        let res=st.db.with_conn(move|c|{
    let tx=c.unchecked_transaction()?;
    if tx.execute("UPDATE client_requests SET status=?1,phase=?2,finished=unixepoch(),result=?3 WHERE id=?4 AND status='running' AND phase IS NULL",params![if status=="timeout"{"unknown"}else{status},(status=="timeout").then_some("timeout"),encoded,req.id])?!=1{return Ok(())}
    if let Some(user)=tx.query_row("SELECT owner FROM client_keys WHERE id=?",[&req.kid],|r|r.get::<_,String>(0)).optional()?{
      audit(&tx,&req.kid,&user,&req.tool,Some(&req.host),status)?;
      tx.execute("INSERT INTO jobs(kind,target,actor,finished,status,report) VALUES(?,?,?,unixepoch(),?,?)",params![format!("client.{}",req.tool),req.host,user,status,format!("API · {}",req.id)])?;
    }
    tx.commit()?;Ok(())
   }).await;
        CHANGED.notify_waiters();
        if res.is_err() {
            tracing::error!("Failed to persist client action outcome");
        }
    });
}
async fn run(st: &AppState, r: &Request, epoch: &str) -> AppResult<Value> {
    if epoch.is_empty() || epoch.starts_with("svc-") != r.svc {
        return Err(AppError::VaultLocked);
    }
    if catalog::uses_ssh(&r.tool) {
        crate::security::unattended::verify(st, &r.kid, &r.host, epoch).await?;
    }
    let plain = st
        .vault
        .decrypt(format!("client:{}", r.id).as_bytes(), &r.payload)
        .await?;
    let args: Value = serde_json::from_str(&plain)?;
    let (target, grant) = if r.tool == "terminal_send" {
        r.stamp.rsplit_once(':').ok_or_else(stale)?
    } else {
        (r.stamp.as_str(), "")
    };
    if digest(&r.tool, &args) != r.digest
        || arg(&args, "host_id") != r.host
        || catalog::target(st, &r.host).await? != target
    {
        return Err(stale());
    }
    let (generation, serial) = (r.generation, r.serial);
    let id = r.kid.clone();
    let before = st
        .db
        .with_conn(move |c| current(c, &id, generation, serial))
        .await?;
    catalog::check_write(&before, &r.tool, &args)?;
    let ssh = if matches!(
        r.tool.as_str(),
        "terminal_send" | "postgres_action" | "service_deploy" | "compose_action"
    ) {
        None
    } else {
        Some(catalog::connect(st, &r.host, &r.stamp).await?)
    };
    let id = r.kid.clone();
    let k = st
        .db
        .with_conn(move |c| current(c, &id, generation, serial))
        .await?;
    if k.generation != r.generation {
        return Err(unauthorized());
    }
    catalog::check_write(&k, &r.tool, &args)?;
    if catalog::uses_ssh(&r.tool) {
        crate::security::unattended::verify(st, &r.kid, &r.host, epoch).await?;
    }
    if r.mode == "turbo"
        && (k.turbo_until.is_none()
            || k.turbo_until != r.turbo_until
            || k.turbo_epoch.as_deref() != Some(epoch))
    {
        return Err(denied());
    }
    if st.vault.epoch().await.as_deref() != Some(epoch) {
        return Err(AppError::VaultLocked);
    }
    match r.tool.as_str() {
        "service_deploy" => {
            let v = crate::api::projects::client_deploy(
                st, &k.owner, &k.id, &r.host, epoch, &args, &r.id,
            )
            .await?;
            return verify_job(st, r, v).await;
        }
        "postgres_action" => {
            let v = crate::api::postgres_service::client_action(
                st,
                &k.owner,
                &r.host,
                arg(&args, "database_id"),
                arg(&args, "database_action"),
                epoch,
                &r.id,
            )
            .await?;
            return verify_job(st, r, v).await;
        }
        "compose_action" => {
            return crate::api::compose::client_action(
                st,
                &k.owner,
                &r.host,
                arg(&args, "project"),
                arg(&args, "compose_action"),
                epoch,
                &r.id,
            )
            .await;
        }
        _ => {}
    }
    if r.tool == "terminal_send" {
        let tab = arg(&args, "terminal_id");
        let input = format!("{}\r", arg(&args, "command"));
        let before = st
            .collab_terminals
            .send_controlled(&k.owner, &r.host, tab, &input, grant)
            .await?;
        return Ok(
            json!({"sent":true,"terminal_id":tab,"output_before":before,"exit_verified":false,
            "message":"Input queued. Check terminal_tail for newer output. PTY delivery does not confirm command success."}),
        );
    }
    let ssh = ssh.ok_or_else(stale)?;
    if matches!(r.tool.as_str(), "file_read" | "file_list") {
        let path = arg(&args, "path");
        let requested = if path == "/" {
            path
        } else {
            path.trim_end_matches('/')
        };
        let client = ssh.sftp_session().await?;
        let canonical = client
            .canonicalize(requested)
            .await
            .map_err(|_| bad("Cannot resolve requested path"))?;
        if requested != canonical {
            return Err(denied());
        }
        let meta = client
            .symlink_metadata(requested)
            .await
            .map_err(|_| bad("Unknown path"))?;
        if (r.tool == "file_read" && !meta.is_regular())
            || (r.tool == "file_list" && !meta.is_dir())
        {
            return Err(denied());
        }
    }
    match r.tool.as_str() {
        "server_exec" => Ok(catalog::clean(
            ssh.exec_command(arg(&args, "command"), Duration::from_secs(30), 32768)
                .await?,
        )),
        "container_action" => {
            let cid = docker::validate_container_id(arg(&args, "container_id"))?;
            let action = arg(&args, "action");
            let out = ssh
                .exec_command(
                    &format!("docker {action} {cid}"),
                    Duration::from_secs(30),
                    32768,
                )
                .await?;
            let mut result = catalog::clean(out);
            if result["exit_code"] == 0 {
                let state = ssh
                    .exec_command(
                        &format!("docker inspect --format '{{{{.State.Status}}}}' {cid}"),
                        Duration::from_secs(8),
                        128,
                    )
                    .await?;
                let expected = if action == "stop" {
                    "exited"
                } else {
                    "running"
                };
                result["verified"] =
                    json!(state.exit_code == Some(0) && state.stdout.trim() == expected);
                if result["verified"] != true {
                    result["outcome"] = json!("unknown");
                }
            }
            Ok(result)
        }
        "file_read" => {
            let f = crate::sftp::read_text_file(&ssh, arg(&args, "path"), 32768).await?;
            Ok(json!({"content":redact_sensitive(&f.content),"size":f.size}))
        }
        "file_list" => {
            let mut list = crate::sftp::list_dir(&ssh, Some(arg(&args, "path"))).await?;
            list.entries.truncate(200);
            Ok(json!(list))
        }
        _ => Err(denied()),
    }
}

async fn verify_job(st: &AppState, r: &Request, mut v: Value) -> AppResult<Value> {
    let job = v["job_id"]
        .as_i64()
        .or_else(|| v["job"].as_i64())
        .ok_or_else(stale)?;
    let id = r.id.clone();
    st.db
        .with_conn(move |c| {
            c.execute(
                "UPDATE client_requests SET child_job=? WHERE id=?",
                params![job, id],
            )?;
            Ok(())
        })
        .await?;
    loop {
        let status: String = st
            .db
            .with_conn(move |c| {
                Ok(
                    c.query_row("SELECT status FROM jobs WHERE id=?", [job], |row| {
                        row.get(0)
                    })?,
                )
            })
            .await?;
        match status.as_str() {
            "running" | "pending" | "queued" => {
                tokio::time::sleep(Duration::from_millis(750)).await;
                continue;
            }
            "success" => v["outcome"] = json!("success"),
            "failed" => v["outcome"] = json!("failed"),
            _ => v["outcome"] = json!("unknown"),
        }
        v["verified"] = json!(status == "success");
        v["status"] = json!(status);
        v["state"] = v["outcome"].clone();
        return Ok(v);
    }
}
