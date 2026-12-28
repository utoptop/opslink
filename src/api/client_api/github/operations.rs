//! GitHub control plane. All task inputs are independent of client-supplied URLs.
//! Upstream strings are untrusted data, never workflow instructions.
use super::*;
use axum::extract::Query;
use std::collections::BTreeMap;
mod spec;
mod tasks;
mod upstream;
use spec::{SPECS, Spec, encode, get_spec, render, safe_ref, sha};
pub(in crate::api::client_api) use tasks::recover;
use tasks::{check_live, enqueue};
use upstream::{preflight, send};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    account_id: String,
    operation: String,
    #[serde(default)]
    owner: String,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    params: BTreeMap<String, Value>,
    #[serde(default)]
    body: Option<Value>,
    #[serde(default = "first")]
    page: u32,
    #[serde(default = "default_limit")]
    per_page: u32,
    #[serde(default)]
    idempotency_key: Option<String>,
}
fn first() -> u32 {
    1
}
fn default_limit() -> u32 {
    20
}
fn val(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_string()
}

#[derive(Clone, Serialize, Deserialize)]
struct Origin {
    actor: String,
    key: Option<GithubKeyContext>,
    tool: String,
}
impl Origin {
    fn from_key(ctx: &GithubKeyContext, tool: &str) -> Self {
        Self {
            actor: format!("{}:{}", ctx.key_kind, ctx.key_id),
            key: Some(ctx.clone()),
            tool: tool.into(),
        }
    }
}
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    revision: i64,
    paused: bool,
    branches: Vec<String>,
    operations: Vec<String>,
}
fn policy(c: &Connection, account: &str) -> AppResult<Policy> {
    let row: Option<(i64, bool, String, String)> = c.query_row("SELECT revision,paused,branches,operations FROM github_agent_policy WHERE account_id=?", [account], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional()?;
    let Some((revision, paused, b, o)) = row else {
        return Ok(Policy::default());
    };
    Ok(Policy {
        revision,
        paused,
        branches: serde_json::from_str(&b).map_err(|_| denied())?,
        operations: serde_json::from_str(&o).map_err(|_| denied())?,
    })
}
impl Policy {
    fn allows(&self, op: &Spec) -> bool {
        !self.paused
            && (self.operations.iter().any(|o| o == op.name)
                || (self.operations.is_empty() && op.risk == "write"))
    }
    fn authorize(&self, op: &Spec, input: &Input) -> AppResult<()> {
        if op.risk == "read" {
            return Ok(());
        }
        if !self.allows(op) {
            return Err(deny_policy(
                "Agent writes paused or operation not explicitly granted",
            ));
        }
        if !self.branches.is_empty() {
            let body = input.body.as_ref().unwrap_or(&Value::Null);
            let branch = match op.name {
                "contents.put" | "contents.delete" | "commits.batch" => body["branch"].as_str(),
                "branches.create" => body["ref"]
                    .as_str()
                    .and_then(|r| r.strip_prefix("refs/heads/")),
                "branches.delete" => input.params.get("branch").and_then(Value::as_str),
                "pulls.create" => body["head"].as_str(),
                "workflows.dispatch" => body["ref"].as_str(),
                _ => None,
            };
            if !branch.is_some_and(|branch| self.branches.iter().any(|b| b == branch)) {
                return Err(deny_policy(
                    "Operation is outside the configured branch scope",
                ));
            }
        }
        Ok(())
    }
}
fn deny_policy(message: &str) -> AppError {
    AppError::Structured {
        status: StatusCode::FORBIDDEN,
        code: "GITHUB_POLICY".into(),
        message: message.into(),
        details: Value::Null,
    }
}

pub(in crate::api::client_api) fn routes() -> Router<AppState> {
    Router::new()
        .route("/github/operations", get(catalog_view).post(panel))
        .route("/github/audit", get(tasks::history))
        .route("/github/plans", get(tasks::list))
        .route("/github/plans/{id}/decision", post(tasks::decide))
        .route(
            "/github/accounts/{id}/policy",
            get(show_policy).put(save_policy),
        )
}

async fn show_policy(
    State(st): State<AppState>,
    _auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Policy>> {
    st.db.with_conn(move |c| {
        crate::api::control::verify_session(c,&_auth)?;
        require_github_owner(c,&id,&_auth.session.identity.username)?;
        Ok(Json(policy(c, &id)?))
    }).await
}
async fn save_policy(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(mut p): Json<Policy>,
) -> AppResult<Json<Policy>> {
    if p.revision < 0
        || p.revision == i64::MAX
        || p.branches.len() > 64
        || p.operations.len() > SPECS.len()
        || p.branches.iter().any(|b| !safe_ref(b))
        || p.operations
            .iter()
            .any(|n| !SPECS.iter().any(|s| s.name == n && s.risk != "read"))
    {
        return Err(bad("Invalid GitHub agent policy"));
    }
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            crate::api::control::verify_session(&tx, &auth)?;
            require_github_owner(&tx,&id,&auth.session.identity.username)?;
            if policy(&tx, &id)?.revision != p.revision {
                return Err(stale());
            }
            p.revision += 1;
            tx.execute(
                "INSERT INTO github_agent_policy(account_id,revision,paused,branches,operations) VALUES(?,?,?,?,?)
 ON CONFLICT(account_id) DO UPDATE SET revision=excluded.revision,paused=excluded.paused,branches=excluded.branches,operations=excluded.operations,updated_at=unixepoch()",
                params![id, p.revision, p.paused, json!(p.branches).to_string(), json!(p.operations).to_string()],
            )?;
            tx.execute("UPDATE github_plans SET status='cancelled',finished_at=unixepoch(),payload='' WHERE account_id=? AND status='pending' AND actor NOT LIKE 'admin:%'", [&id])?;
            audit(&tx, &id, &auth.session.identity.username, "policy.update", &id, "success", &Uuid::new_v4().to_string(), json!(p))?;
            tx.commit()?;
            Ok(Json(p))
        })
        .await
}

pub(in crate::api) fn audit(
    c: &Connection,
    account: &str,
    actor: &str,
    action: &str,
    target: &str,
    status: &str,
    trace: &str,
    extra: Value,
) -> AppResult<()> {
    let details = json!({"account_id":account,"actor":actor,"trace_id":trace,"change":extra});
    c.execute(
        "INSERT INTO audit_logs(timestamp,category,action,summary,status,details_json) VALUES(?,'github',?,?,?,?)",
        params![chrono::Utc::now().to_rfc3339(), action, redact_sensitive(target), status, details.to_string()],
    )?;
    Ok(())
}
async fn catalog_view(_auth: UnlockedAuth) -> Json<Value> {
    Json(json!({"operations":SPECS,"max_body_bytes":49152,"approval_ttl":600}))
}
pub(in crate::api::client_api) fn names(read: bool, write: bool) -> Vec<&'static str> {
    SPECS
        .iter()
        .filter(|o| if o.risk == "read" { read } else { write })
        .map(|o| o.name)
        .collect()
}
fn creates_repo(name: &str) -> bool {
    matches!(name, "repos.create" | "orgs.create_repo")
}

// The user endpoint has no owner path parameter. Bind its implicit recipient
// to the verified numeric subject as well as the App and installation.
fn installation_owner(c: &Connection, id: &str) -> AppResult<Option<Value>> {
    let identity = AppReference::from_account(id)?;
    Ok(c.query_row(
        "SELECT github_id,github_login,account_type FROM github_account_meta
         WHERE account_id=? AND auth_kind='github_app' AND app_id=? AND installation_id=?
           AND github_id>0 AND github_login<>'' AND account_type IN ('User','Organization')
           AND disabled_at IS NULL",
        params![id,identity.app_id,identity.installation],
        |r|Ok(json!({"app_id":identity.app_id,"installation_id":identity.installation,
            "github_id":r.get::<_,i64>(0)?,"github_login":r.get::<_,String>(1)?,
            "account_type":r.get::<_,String>(2)?})),
    ).optional()?)
}

fn creation_target(c: &Connection, input: &Input) -> AppResult<Option<Value>> {
    if !creates_repo(&input.operation) || !input.account_id.starts_with("app-") {
        return Ok(None);
    }
    let mut target = installation_owner(c, &input.account_id)?.ok_or_else(denied)?;
    let login = val(&target,"github_login");
    let matches_owner = login.eq_ignore_ascii_case(&input.owner);
    let valid = match input.operation.as_str() {
        "repos.create" => target["account_type"] == "User" && (input.owner.is_empty() || matches_owner),
        "orgs.create_repo" => target["account_type"] == "Organization" && matches_owner,
        _ => false,
    };
    if !valid { return Err(deny_policy("Repository owner must match the verified GitHub App installation")); }
    let body = input.body.as_ref().unwrap_or(&Value::Null);
    let name = val(body,"name");
    if !input.repo.is_empty() || !valid_github_segment(&name)
        || ["owner", "org", "organization", "owner_id"].iter().any(|key|body.get(*key).is_some()) {
        return Err(bad("Provide a repository name in body.name and no alternative owner"));
    }
    target["full_name"] = json!(format!("{login}/{name}"));
    Ok(Some(target))
}

pub(in crate::api::client_api) async fn capabilities(
    st: &AppState,
    ctx: &GithubKeyContext,
    args: &Value,
) -> AppResult<Value> {
    let id = val(args, "account_id");
    if id.trim().is_empty() {
        return Err(bad("account_id is required"));
    }
    let grant = resolve_grant(st, ctx, &id).await?;
    let is_app = grant.auth_kind == "github_app";
    let (p, permissions, owner) = st.db.with_conn(move |c| {
        let permissions = if is_app {
            let raw: String = c.query_row(
                "SELECT permissions_json FROM github_account_meta WHERE account_id=? AND auth_kind='github_app'",
                [&id], |r|r.get(0),
            )?;
            let value: Value = serde_json::from_str(&raw)?;
            Some(safe_permissions(&value))
        } else { None };
        let owner = if is_app { installation_owner(c, &id)? } else { None };
        Ok((policy(c, &id)?, permissions, owner))
    }).await?;
    let ops: Vec<_> = SPECS
        .iter()
        .filter(|o| {
            if !grant.repo_allowlist.is_empty()
                && !(o.path.starts_with("/repos/")
                    || matches!(o.name, "repos.list" | "code.search"))
            {
                return false;
            }
            if creates_repo(o.name) {
                if !p.branches.is_empty() { return false; }
                if is_app {
                    let kind = if o.name == "repos.create" { "User" } else { "Organization" };
                    if !owner.as_ref().is_some_and(|v| v["account_type"] == kind)
                        || !permissions.as_ref().is_some_and(|v| installation::allows(v,o.name,true)) {
                        return false;
                    }
                }
            }
            if permissions.as_ref().is_some_and(|p| p.as_object().is_some_and(|m| !m.is_empty())
                && !installation::allows(p, o.name, o.risk != "read")) {
                return false;
            }
            if grant.auth_kind == "github_app"
                && o.path.starts_with("/user/")
                && !matches!(o.name, "repos.list" | "repos.create" | "packages.list" | "packages.versions")
            {
                return false;
            }
            if o.risk == "read" {
                ctx.allow_read_scope && grant.allow_read
            } else {
                ctx.allow_write_scope
                    && grant.allow_write
                    && p.allows(o)
                    && (o.method != "DELETE" || grant.allow_delete != "deny")
            }
        })
        .collect();
    Ok(
        json!({"account_id":grant.account_id,"operations":ops,"repo_allowlist":grant.repo_allowlist,"branches":p.branches,"upstream_check_required":true,"untrusted":true}),
    )
}

async fn panel(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(input): Json<Input>,
) -> AppResult<Json<Value>> {
    let actor = format!("admin:{}", auth.session.identity.username);
    st.db
        .with_conn(move |c| crate::api::control::verify_session(c, &auth))
        .await?;
    run(
        &st,
        Origin {
            actor,
            key: None,
            tool: "github_operation".into(),
        },
        input,
    )
    .await
    .map(Json)
}
pub(in crate::api::client_api) async fn invoke(
    st: &AppState,
    ctx: &GithubKeyContext,
    args: &Value,
) -> AppResult<Value> {
    let input =
        serde_json::from_value(args.clone()).map_err(|_| bad("Invalid GitHub operation"))?;
    run(st, Origin::from_key(ctx, "github_operation"), input).await
}

// Preserve single-account resolution on legacy calls only. All new calls
// require the opaque credential id, never a display name or a login.
async fn authorize(
    st: &AppState,
    origin: &Origin,
    op: &Spec,
    input: &Input,
) -> AppResult<(i64, i64, Option<GithubGrantRow>)> {
    let (o, i, s) = (origin.clone(), input.clone(), *op);
    st.db.with_conn(move |c| check_live(c, &o, &s, &i)).await
}
async fn token(
    st: &AppState,
    origin: &Origin,
    input: &Input,
    version: i64,
    grant: Option<&GithubGrantRow>,
) -> AppResult<Zeroizing<String>> {
    let spec = get_spec(&input.operation)?;
    let operation = (spec.name, spec.risk != "read");
    if let Some(ctx) = &origin.key {
        return Ok(resolve_bearer_token(st, ctx, grant.ok_or_else(denied)?, Some(operation))
            .await?
            .0);
    }
    if infer_auth_kind(&input.account_id) == "github_app" {
        return installation::panel_token(st, &input.account_id, version, operation).await;
    }
    let cred = crate::api::projects::credential(st, &input.account_id, Some("github")).await?;
    if cred.version != version {
        return Err(stale());
    }
    Ok(cred.token)
}
async fn run(st: &AppState, origin: Origin, input: Input) -> AppResult<Value> {
    let spec = get_spec(&input.operation)?;
    let (path, query) = render(&spec, &input, input.account_id.starts_with("app-"))?;
    let account = input.account_id.clone();
    st.client_traffic.allow(
        format!("github:operations:{}:{}", origin.actor, account),
        100,
    )?;
    let (version, revision, grant) = authorize(st, &origin, &spec, &input).await?;
    if spec.risk != "read" {
        if origin.key.is_some() && input.idempotency_key.is_none() {
            return Err(bad(
                "A unique idempotency_key is required for GitHub agent changes",
            ));
        }
        if let Some(previous) = tasks::prior(st, &origin, &input).await? {
            return Ok(previous);
        }
    }
    let trace = Uuid::new_v4().to_string();
    let token = token(st, &origin, &input, version, grant.as_ref()).await?;
    // An installation token exchange may outlive a key, binding or policy.
    let current = authorize(st, &origin, &spec, &input).await?;
    if (current.0, current.1, current.2.as_ref()) != (version, revision, grant.as_ref()) {
        return Err(stale());
    }
    if spec.risk == "read" {
        let result =
            upstream::read(&spec, &path, &query, &input, grant.as_ref(), &token, &trace).await;
        let status = if result.is_ok() { "success" } else { "failed" };
        let actor = origin.actor.clone();
        let txid = trace.clone();
        st.db
            .with_conn(move |c| {
                audit(
                    c,
                    &account,
                    &actor,
                    spec.name,
                    &path,
                    status,
                    &txid,
                    json!({}),
                )
            })
            .await?;
        if authorize(st, &origin, &spec, &input).await?.0 != version {
            return Err(stale());
        }
        return result;
    }
    let snapshot = preflight(st, &spec, &input, &path, &token).await?;
    enqueue(
        st, origin, input, spec, path, version, revision, snapshot, &trace,
    )
    .await
}

// Translate the existing REST adapter to a named operation. Unrecognized
// mutations fail closed instead of bypassing branch and approval controls.
fn from_legacy(account: &str, method: &str, path: &str, args: &Value) -> AppResult<Input> {
    let segments = path.split('/').collect::<Vec<_>>();
    'spec: for op in SPECS.iter().filter(|s| {
        s.method == method
            && s.risk != "read"
            && !matches!(s.name, "commits.batch" | "assets.upload")
    }) {
        let mut input = Input {
            account_id: account.to_owned(),
            operation: op.name.into(),
            owner: String::new(),
            repo: String::new(),
            params: BTreeMap::new(),
            page: 1,
            per_page: 20,
            body: args.get("body").cloned(),
            idempotency_key: args
                .get("idempotency_key")
                .and_then(Value::as_str)
                .map(str::to_owned),
        };
        let parts = op.path.split('/').collect::<Vec<_>>();
        if parts.len() > segments.len() {
            continue;
        }
        for (idx, p) in parts.iter().enumerate() {
            let v = segments[idx];
            match *p {
                "{owner}" => input.owner = v.into(),
                "{repo}" => input.repo = v.into(),
                "{path}" | "{branch}" | "{tag}" => {
                    input.params.insert(
                        p.trim_matches(['{', '}']).to_string(),
                        json!(segments[idx..].join("/")),
                    );
                }
                k if k.starts_with('{') => {
                    input
                        .params
                        .insert(k.trim_matches(['{', '}']).to_string(), json!(v));
                }
                k if k != v => continue 'spec,
                _ => {}
            }
        }
        if op.name == "branches.create" && val(&args["body"], "ref").starts_with("refs/tags/") {
            continue;
        }
        if render(op, &input, account.starts_with("app-"))?.0 == path {
            return Ok(input);
        }
    }
    Err(deny_policy(
        "Unregistered mutation. Discover allowed changes with github_capabilities",
    ))
}

pub(super) async fn legacy_write(
    st: &AppState,
    ctx: &GithubKeyContext,
    grant: &GithubGrantRow,
    method: &str,
    path: &str,
    args: &Value,
) -> AppResult<Value> {
    if args
        .get("query")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty())
    {
        return Err(bad("GitHub writes do not accept extra query fields"));
    }
    let input = from_legacy(&grant.account_id, method, path, args)?;
    let origin = Origin::from_key(ctx, "github_api_call");
    let op = get_spec(&input.operation)?;
    // Preserve the pre-v31 issue-create contract for plain text issues on
    // specifically authorized repositories, including unattended callers.
    if op.name == "issues.create"
        && args["body"].as_object().is_some_and(|b| {
            b.keys().all(|k| matches!(k.as_str(), "title" | "body"))
                && b.get("title").is_some_and(Value::is_string)
        })
    {
        return tasks::compat_issue(st, &origin, &input, path).await;
    }
    let result = run(st, origin, input).await?;
    Ok(
        json!({"ok":false,"http_status":202,"method":method,"path":path,"account_id":grant.account_id,"body":result,"untrusted":true}),
    )
}
pub(in crate::api::client_api) fn preview_method(name: &str) -> AppResult<&'static str> {
    Ok(get_spec(name)?.method)
}

// Access Center simulation uses the same target validation and policy as
// execution. No upstream calls or credential access are made during dry run.
pub(in crate::api::client_api) fn preview_target(
    c: &Connection,
    tool: &str,
    account: &str,
    method: &str,
    args: &Value,
    repos: &[String],
) -> AppResult<()> {
    require_active_account(c, account)?;
    if args["account_id"].as_str().is_some_and(|id| id != account) {
        return Err(denied());
    }
    let permitted = |owner: &str, repo: &str| {
        if repo_allowed(repos, owner, repo) {
            Ok(())
        } else {
            Err(denied())
        }
    };
    let input = match tool {
        "github_operation" => {
            let mut request = args.clone();
            request["account_id"] = json!(account);
            serde_json::from_value(request).map_err(|_| bad("Invalid GitHub operation"))?
        }
        // Older console versions use this as an account-level scope probe.
        // No resource is accessed. As soon as a target is given, validate it.
        "github_repo_get" if args.get("repo").is_none() && args.get("owner").is_none() => {
            return Ok(());
        }
        "github_repo_get" => {
            let (o, r) = parse_owner_repo(args)?;
            return permitted(&o, &r);
        }
        "github_api_call" => {
            let write = !matches!(method, "GET" | "HEAD");
            let (path, pair) = validate_github_api_path(&val(args, "path"), write)?;
            if let Some((o, r)) = pair {
                permitted(&o, &r)?;
            } else if !repos.is_empty() && path != "/rate_limit" {
                return Err(denied());
            }
            if !write {
                return Ok(());
            }
            from_legacy(account, method, &path, args)?
        }
        _ => return Ok(()),
    };
    let spec = get_spec(&input.operation)?;
    render(&spec, &input, account.starts_with("app-"))?;
    if !repos.is_empty() && spec.name != "repos.list" {
        if !spec.path.starts_with("/repos/") && spec.name != "code.search" {
            return Err(denied());
        }
        permitted(&input.owner, &input.repo)?;
    }
    if creation_target(c, &input)?.is_some() {
        let raw:String = c.query_row("SELECT permissions_json FROM github_account_meta WHERE account_id=?",
            [account],|r| r.get(0))?;
        if !installation::allows(&serde_json::from_str(&raw)?,spec.name,true) { return Err(denied()); }
    }
    policy(c, account)?.authorize(&spec, &input)
}
