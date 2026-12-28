use super::*;
use crate::api::control;
use chrono::Utc;

pub(super) fn check_live(
    c: &Connection,
    origin: &Origin,
    op: &Spec,
    input: &Input,
) -> AppResult<(i64, i64, Option<GithubGrantRow>)> {
    let id = &input.account_id;
    require_active_account(c, id)?;
    let version = c.query_row(
        "SELECT version FROM project_keys WHERE id=? AND kind='github'",
        [id],
        |r| r.get(0),
    )?;
    let Some(k) = &origin.key else {
        let owner = origin.actor.strip_prefix("admin:").ok_or_else(denied)?;
        require_github_owner(c, id, owner)?;
        creation_target(c,input)?;
        return Ok((version, 0, None));
    };
    let write = op.risk != "read";
    let p = policy(c, id)?;
    p.authorize(op, input)?;
    if k.key_kind == "client" {
        let key = current(c, &k.key_id, k.admission.0, k.admission.1)?;
        if key.profile.run_mode != k.run_mode
            || !catalog::allowed(&key, &origin.tool)
            || !key.allows(if write { "github.write" } else { "github.read" })
        {
            return Err(denied());
        }
        if write {
            control::allow_write(c, &k.key_id)?;
        }
    } else {
        let proof = k.workspace_proof.as_ref().ok_or_else(denied)?;
        let live = crate::api::client_api::iam::workspace_key(c, proof)?;
        if live.id != format!("workspace:{}", k.key_id)
            || live.generation != k.admission.0
            || live.profile.run_mode != k.run_mode
            || !catalog::allowed(&live, &origin.tool)
            || !live.allows(if write { "github.write" } else { "github.read" })
        {
            return Err(denied());
        }
    }
    require_key_github_binding(c, &k.key_kind, &k.key_id, id, write, op.method == "DELETE")?;
    let g = load_key_github_grants(c, &k.key_kind, &k.key_id)?
        .into_iter()
        .find(|g| g.account_id == *id)
        .ok_or_else(denied)?;
    if (write && (!g.allow_write || !k.allow_write_scope))
        || (!write && (!g.allow_read || !k.allow_read_scope))
        || (op.method == "DELETE" && g.allow_delete == "deny")
    {
        return Err(denied());
    }
    if !g.repo_allowlist.is_empty()
        && op.name != "repos.list"
        && (!(op.path.starts_with("/repos/") || op.name == "code.search")
            || !repo_allowed(&g.repo_allowlist, &input.owner, &input.repo))
    {
        return Err(deny_policy(
            "Operation outside the authorized repository set",
        ));
    }
    creation_target(c,input)?;
    Ok((version, p.revision, Some(g)))
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Binding {
    pub origin: Origin,
    pub input: Input,
    pub version: i64,
    pub revision: i64,
    pub snapshot: Value,
    pub expires: i64,
}

impl Binding {
    pub(super) fn verify(&self, c: &Connection) -> AppResult<()> {
        if self.expires <= Utc::now().timestamp() {
            return Err(stale());
        }
        let (version, revision, _) = check_live(
            c,
            &self.origin,
            &get_spec(&self.input.operation)?,
            &self.input,
        )?;
        if let Some(target) = creation_target(c,&self.input)?
            && self.snapshot["installation_owner"] != target {
            return Err(stale());
        }
        if (self.version, self.revision) != (version, revision) {
            return Err(stale());
        }
        Ok(())
    }
}
fn aad(id: &str, digest: &str) -> String {
    format!("github-plan:{id}:{digest}")
}
fn digest(input: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(input.as_bytes()))
}
fn resource(input: &Input) -> String {
    if input.repo.is_empty() {
        format!("account:{}", input.account_id)
    } else {
        format!("repo:{}/{}", input.owner, input.repo).to_ascii_lowercase()
    }
}

fn cleanup(c: &Connection) -> AppResult<()> {
    c.execute("UPDATE github_plans SET status='expired',payload='',finished_at=unixepoch() WHERE status='pending' AND expires_at<=unixepoch()", [])?;
    c.execute("UPDATE jobs SET status='unknown',finished=unixepoch() WHERE id IN (SELECT job_id FROM github_plans WHERE status='running' AND expires_at+180<unixepoch())", [])?;
    c.execute("UPDATE github_plans SET status='unknown',payload='',finished_at=unixepoch() WHERE status='running' AND expires_at+180<unixepoch()", [])?;
    c.execute("DELETE FROM github_plans WHERE status NOT IN ('unknown','pending','running') AND finished_at<unixepoch()-2592000", [])?;
    Ok(())
}
pub(in crate::api::client_api) fn recover(c: &Connection) -> AppResult<()> {
    let tx = c.unchecked_transaction()?;
    tx.execute("UPDATE jobs SET status='unknown',finished=unixepoch() WHERE id IN (SELECT job_id FROM github_plans WHERE status='running')", [])?;
    tx.execute("UPDATE github_plans SET status='unknown',payload='',finished_at=unixepoch() WHERE status='running'", [])?;
    cleanup(&tx)?;
    tx.commit()?;
    Ok(())
}
const FIELDS: &str = "id,account_id,actor,operation,method,path,risk,digest,status,created_at,expires_at,reviewer,job_id,result_status,payload";
fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(Value, String)> {
    let id: String = r.get(0)?;
    Ok((
        json!({"id":id,"trace_id":id,"account_id":r.get::<_,String>(1)?,"actor":r.get::<_,String>(2)?,
 "operation":r.get::<_,String>(3)?,"method":r.get::<_,String>(4)?,"path":r.get::<_,String>(5)?,"risk":r.get::<_,String>(6)?,
 "digest":r.get::<_,String>(7)?,"status":r.get::<_,String>(8)?,"created_at":r.get::<_,i64>(9)?,"expires_at":r.get::<_,i64>(10)?,
 "reviewer":r.get::<_,Option<String>>(11)?,"job_id":r.get::<_,Option<i64>>(12)?,"result_status":r.get::<_,Option<i64>>(13)?}),
        r.get(14)?,
    ))
}
async fn open(st: &AppState, plan: &Value, encrypted: &str) -> AppResult<Binding> {
    let d = val(plan, "digest");
    let text = st
        .vault
        .decrypt(aad(&val(plan, "id"), &d).as_bytes(), encrypted)
        .await?;
    if digest(&text) != d {
        return Err(stale());
    }
    let b: Binding = serde_json::from_str(&text).map_err(|_| stale())?;
    let input = &b.input;
    let spec = get_spec(&input.operation)?;
    let (path, _) = render(&spec, input, input.account_id.starts_with("app-"))?;
    if plan["operation"] != input.operation
        || plan["account_id"] != input.account_id
        || plan["path"] != path
        || plan["method"] != spec.method
        || plan["expires_at"] != b.expires
        || plan["actor"] != b.origin.actor
    {
        return Err(stale());
    }
    Ok(b)
}
async fn details(st: &AppState, (mut plan, encrypted): (Value, String)) -> AppResult<Value> {
    if plan["status"] == "pending" {
        let b = open(st, &plan, &encrypted).await?;
        plan["params"] = json!(b.input.params);
        plan["body"] = sanitize_json(json!(b.input.body), "");
        plan["preview"] = b.snapshot;
        plan["untrusted"] = json!(true);
    }
    Ok(plan)
}
#[derive(Deserialize)]
pub(super) struct Filter {
    account_id: String,
    before: Option<i64>,
    limit: Option<u32>,
}
pub(super) async fn history(
    State(st): State<AppState>,
    _auth: UnlockedAuth,
    Query(q): Query<Filter>,
) -> AppResult<Json<Value>> {
    st.db
        .with_conn(move |c| {
            control::verify_session(c,&_auth)?;
            require_github_owner(c,&q.account_id,&_auth.session.identity.username)?;
            let limit = q.limit.unwrap_or(30).clamp(1, 100) as usize;
            let mut stmt = c.prepare(
                "SELECT id,timestamp,category,host_id,host_name,action,summary,status,details_json
             FROM audit_logs WHERE category='github' AND (CASE WHEN json_valid(details_json) THEN json_extract(details_json,'$.account_id') END)=?
             AND id<? ORDER BY id DESC LIMIT ?",
            )?;
            let mut items = stmt.query_map(params![q.account_id, q.before.unwrap_or(i64::MAX), limit + 1], crate::db::map_audit_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
            let cursor = (items.len() > limit).then(|| items[limit - 1].id);
            items.truncate(limit);
            Ok(Json(json!({"items":items,"next_before":cursor})))
        })
        .await
}

pub(super) async fn list(
    State(st): State<AppState>,
    _auth: UnlockedAuth,
    Query(q): Query<Filter>,
) -> AppResult<Json<Value>> {
    let rows = st
        .db
        .with_conn(move |c| {
            cleanup(c)?;
            control::verify_session(c,&_auth)?;
            require_github_owner(c,&q.account_id,&_auth.session.identity.username)?;
            let limit = q.limit.unwrap_or(30).clamp(1, 60) as usize;
            let mut stmt = c.prepare(&format!("SELECT {FIELDS},rowid FROM github_plans WHERE account_id=? AND rowid<? ORDER BY rowid DESC LIMIT ?"))?;
            let mut plans = stmt.query_map(params![q.account_id, q.before.unwrap_or(i64::MAX), limit + 1], |r| Ok((row(r)?, r.get::<_, i64>(15)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            let cursor = (plans.len() > limit).then(|| plans[limit - 1].1);
            plans.truncate(limit);
            Ok((plans, cursor))
        })
        .await?;
    let mut results = vec![];
    for (r, _) in rows.0 {
        results.push(details(&st, r).await?)
    }
    Ok(Json(json!({"plans":results,"next_before":rows.1})))
}

// Look up retries before hitting GitHub. A successful mutation may have
// changed the very revision that the original preflight required.
pub(super) async fn prior(
    st: &AppState,
    origin: &Origin,
    input: &Input,
) -> AppResult<Option<Value>> {
    let Some(key) = input.idempotency_key.clone() else {
        return Ok(None);
    };
    let actor = origin.actor.clone();
    let account = input.account_id.clone();
    let expected = digest(&json!(input).to_string());
    let existing = st
        .db
        .with_conn(move |c| {
            cleanup(c)?;
            let sql = format!("SELECT {FIELDS},input_digest FROM github_plans WHERE account_id=? AND actor=? AND idempotency_key=?");
            Ok(c.query_row(&sql, params![account, actor, key], |r| Ok((row(r)?, r.get::<_, String>(15)?))).optional()?)
        })
        .await?;
    let Some((record, hash)) = existing else {
        return Ok(None);
    };
    if hash != expected {
        return Err(AppError::Conflict(
            "Idempotency key already bound to a different GitHub request".into(),
        ));
    }
    response(st, record).await.map(Some)
}

pub(super) async fn enqueue(
    st: &AppState,
    origin: Origin,
    input: Input,
    spec: Spec,
    path: String,
    version: i64,
    revision: i64,
    snapshot: Value,
    trace: &str,
) -> AppResult<Value> {
    let request_id = input
        .idempotency_key
        .clone()
        .unwrap_or_else(|| trace.to_owned());
    if origin.key.is_some() && input.idempotency_key.is_none() {
        return Err(bad(
            "A unique idempotency_key is required for GitHub agent changes",
        ));
    }
    let input_digest = digest(&json!(input).to_string());
    let b = Binding {
        origin,
        input,
        version,
        revision,
        snapshot,
        expires: Utc::now().timestamp() + 600,
    };
    let text = Zeroizing::new(serde_json::to_string(&b).map_err(|_| bad("Invalid GitHub change"))?);
    let d = digest(&text);
    let encrypted = st
        .vault
        .encrypt_background(aad(trace, &d).as_bytes(), &text)
        .await?;
    let id = trace.to_string();
    let rec = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            cleanup(&tx)?;
            b.verify(&tx)?;
            let acct = &b.input.account_id;
            let actor = &b.origin.actor;
            let prior: Option<(String, String)> = tx.query_row("SELECT id,input_digest FROM github_plans WHERE account_id=? AND actor=? AND idempotency_key=?", params![acct, actor, request_id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
            let id = if let Some((prior, hash)) = prior {
                if hash != input_digest {
                    return Err(AppError::Conflict("Idempotency key already bound to a different GitHub request".into()));
                }
                prior
            } else {
                if tx.query_row("SELECT count(*) FROM github_plans WHERE account_id=? AND status='pending'", [acct], |r| r.get::<_, i64>(0))? >= 100 {
                    return Err(limit());
                }
                tx.execute(
                    "INSERT INTO github_plans(id,account_id,actor,operation,method,path,resource,risk,digest,payload,idempotency_key,input_digest,status,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'pending',?)",
                    params![id, acct, actor, spec.name, spec.method, path, resource(&b.input), spec.risk, d, encrypted, request_id, input_digest, b.expires],
                )?;
                audit(&tx, acct, actor, spec.name, &path, "pending", &id, json!({"digest":d,"risk":spec.risk}))?;
                id
            };
            let record = tx.query_row(&format!("SELECT {FIELDS} FROM github_plans WHERE id=?"), [id], row)?;
            tx.commit()?;
            Ok(record)
        })
        .await?;
    response(st, rec).await
}

async fn response(st: &AppState, rec: (Value, String)) -> AppResult<Value> {
    let mut plan = details(st, rec).await?;
    // The approving administrator alone receives repository preflight content.
    if plan["actor"]
        .as_str()
        .is_some_and(|s| !s.starts_with("admin:"))
    {
        plan.as_object_mut().unwrap().remove("preview");
    }
    Ok(json!({"plan":plan,"untrusted":true}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Decision {
    digest: String,
    decision: String,
}

pub(super) async fn decide(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<Decision>,
) -> AppResult<Json<Value>> {
    let state = match req.decision.as_str() {
        "approve" => "running",
        "cancel" => "cancelled",
        "reject" => "rejected",
        _ => return Err(bad("Invalid plan decision")),
    };
    let reviewer = auth.session.identity.username.clone();
    let pid = id.clone();
    let requester = auth.clone();
    let (plan, encrypted) = st
        .db
        .with_conn(move |c| {
            control::verify_session(c,&requester)?;
            let account:String = c.query_row("SELECT account_id FROM github_plans WHERE id=?", [&pid], |r|r.get(0)).optional()?.ok_or_else(stale)?;
            require_github_owner(c,&account,&requester.session.identity.username)?;
            cleanup(c)?;
            c.query_row(&format!("SELECT {FIELDS} FROM github_plans WHERE id=? AND digest=? AND status='pending' AND expires_at>unixepoch()"), params![pid, req.digest], row).optional()?.ok_or_else(stale)
        })
        .await?;
    let binding = open(&st, &plan, &encrypted).await?;
    let spec = get_spec(&binding.input.operation)?;
    let path = val(&plan, "path");
    let token = if state == "running" {
        let (version, revision, grant) =
            authorize(&st, &binding.origin, &spec, &binding.input).await?;
        if (version, revision) != (binding.version, binding.revision) {
            return Err(stale());
        }
        let token = token(
            &st,
            &binding.origin,
            &binding.input,
            version,
            grant.as_ref(),
        )
        .await?;
        if preflight(&st, &spec, &binding.input, &path, &token).await? != binding.snapshot {
            return Err(stale());
        }
        Some(token)
    } else {
        None
    };
    let claim = binding.clone();
    let target = path.clone();
    let pid = id.clone();
    let epoch = st.vault.epoch().await.ok_or(AppError::VaultLocked)?;
    if !auth.session.identity.unlocked(&st).await {
        return Err(AppError::VaultLocked);
    }
    let job = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            control::verify_session(&tx, &auth)?;
            require_github_owner(&tx,&claim.input.account_id,&auth.session.identity.username)?;
            let job = if state == "running" {
                claim.verify(&tx)?;
                if tx.query_row("SELECT EXISTS(SELECT 1 FROM github_plans WHERE resource=? AND status='running')", [resource(&claim.input)], |r| r.get::<_, bool>(0))? {
                    return Err(AppError::Conflict("Target already has an active GitHub change".into()));
                }
                if tx.query_row("SELECT count(*) FROM github_plans WHERE status='running'", [], |r| r.get::<_, i64>(0))? >= 8 {
                    return Err(limit());
                }
                tx.execute("INSERT INTO jobs(kind,target,actor) VALUES('github.change',?,?)", params![target, reviewer])?;
                Some(tx.last_insert_rowid())
            } else {
                None
            };
            if tx.execute(
                "UPDATE github_plans SET status=?,reviewer=?,job_id=?,payload='',finished_at=CASE WHEN ?='running' THEN NULL ELSE unixepoch() END WHERE id=? AND digest=? AND status='pending' AND expires_at>unixepoch()",
                params![state, reviewer, job, state, pid, val(&plan, "digest")],
            )? != 1
            {
                return Err(stale());
            }
            audit(&tx, &claim.input.account_id, &reviewer, spec.name, &target, state, &pid, json!({"digest":plan["digest"],"job_id":job,"requested_by":claim.origin.actor}))?;
            tx.commit()?;
            Ok(job)
        })
        .await?;
    let (Some(token), Some(job)) = (token, job) else {
        return Ok(Json(json!({"status":state,"trace_id":id})));
    };
    // Once claimed, dropping the browser request must not race a second execution.
    tokio::spawn(async move {
        let outcome = tokio::time::timeout(Duration::from_secs(90), upstream::execute(&st, &binding, &epoch, &path, &token, &id)).await.unwrap_or_else(|_| {
            Err(AppError::Structured {
                status: StatusCode::GATEWAY_TIMEOUT,
                code: "GITHUB_UNKNOWN".into(),
                message: "Timeout, verify the result on GitHub before retrying".into(),
                details: Value::Null,
            })
        });
        let (state, code) = match &outcome {
            Ok(v) => ("success", v["meta"]["status"].as_i64()),
            Err(AppError::Structured { details, .. }) if details["upstream_status"].as_i64().is_some_and(|s| (400..500).contains(&s)) => ("failed", details["upstream_status"].as_i64()),
            Err(e) if e.status_code().is_client_error() => ("failed", None),
            Err(_) => ("unknown", None),
        };
        let trace = id.clone();
        st.db
            .with_conn(move |c| {
                let tx = c.unchecked_transaction()?;
                tx.execute("UPDATE github_plans SET status=?,finished_at=unixepoch(),result_status=? WHERE id=? AND status='running'", params![state, code, trace])?;
                tx.execute("UPDATE jobs SET status=?,finished=unixepoch(),report=? WHERE id=?", params![state, format!("GitHub {} · {state} · {trace}", spec.name), job])?;
                audit(&tx, &binding.input.account_id, &binding.origin.actor, spec.name, &path, state, &trace, json!({"http_status":code,"job_id":job}))?;
                tx.commit()?;
                Ok(())
            })
            .await?;
        let mut result = outcome?;
        result["status"] = json!(state);
        Ok(Json(result))
    })
    .await
    .map_err(|_| AppError::Internal("Check the persisted GitHub job state".into()))?
}

// Narrow backwards compatibility path. Claim the same durable resource lock
// and recheck authorization before sending once. Never store a plaintext issue.
pub(super) async fn compat_issue(
    st: &AppState,
    origin: &Origin,
    input: &Input,
    path: &str,
) -> AppResult<Value> {
    let spec = get_spec("issues.create")?;
    let (version, revision, grant) = authorize(st, origin, &spec, input).await?;
    let token = token(st, origin, input, version, grant.as_ref()).await?;
    let id = Uuid::new_v4().to_string();
    let b = Binding {
        origin: origin.clone(),
        input: input.clone(),
        version,
        revision,
        snapshot: Value::Null,
        expires: Utc::now().timestamp() + 60,
    };
    let request = input.idempotency_key.clone().unwrap_or_else(|| id.clone());
    let (trace, target) = (id.clone(), path.to_string());
    let job = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            cleanup(&tx)?;
            b.verify(&tx)?;
            let actor = &b.origin.actor;
            let acct = &b.input.account_id;
            let d = digest(&json!(b.input).to_string());
            tx.execute("INSERT INTO jobs(kind,target,actor) VALUES('github.change',?,?)", params![target, actor])?;
            let job = tx.last_insert_rowid();
            if tx.execute(
                "INSERT OR IGNORE INTO github_plans(id,account_id,actor,operation,method,path,resource,risk,digest,payload,idempotency_key,input_digest,status,expires_at,job_id) VALUES(?,?,?,'issues.create','POST',?,?,'write',?,'',?,?,'running',?,?)",
                params![trace, acct, actor, target, resource(&b.input), d, request, d, b.expires, job],
            )? != 1
            {
                return Err(stale());
            }
            audit(&tx, acct, actor, spec.name, &target, "running", &trace, json!({"job_id":job,"digest":d}))?;
            tx.commit()?;
            Ok(job)
        })
        .await?;
    let outcome = send(HttpMethod::POST, path, input.body.as_ref(), &token).await;
    let (status, code) = match &outcome {
        Ok((_, m)) => ("success", m["status"].as_i64()),
        Err(AppError::Structured { details, .. })
            if details["upstream_status"].as_i64().is_some_and(|s| s < 500) =>
        {
            ("failed", details["upstream_status"].as_i64())
        }
        _ => ("unknown", None),
    };
    let (actor, target, acct, trace) = (
        origin.actor.clone(),
        path.to_owned(),
        input.account_id.clone(),
        id.clone(),
    );
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            tx.execute("UPDATE github_plans SET status=?,result_status=?,finished_at=unixepoch() WHERE id=?", params![status, code, trace])?;
            tx.execute("UPDATE jobs SET status=?,finished=unixepoch() WHERE id=?", params![status, job])?;
            audit(&tx, &acct, &actor, "issues.create", &target, status, &trace, json!({"job_id":job}))?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    let (body, meta) = outcome?;
    if authorize(st, origin, &spec, input).await?.0 != version {
        return Err(stale());
    }
    Ok(
        json!({"ok":true,"account_id":input.account_id,"auth_kind":infer_auth_kind(&input.account_id),"method":"POST","path":path,
 "http_status":meta["status"],"body":body,"original_bytes":body.to_string().len(),"returned_bytes":body.to_string().len(),"truncated":false,"rate_limit_remaining":meta["rate_limit_remaining"],"untrusted":true,"trace_id":id}),
    )
}
