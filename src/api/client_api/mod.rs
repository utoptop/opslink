//! Client credentials never become browser sessions or gain access to the admin router.
mod access;
mod access_center;
mod actions;
use access::{Access, current};
mod activity;
mod catalog;
pub(crate) mod github;
mod network;
pub mod oauth;
mod policy;
mod protocol;
mod queue;
pub(crate) mod team;
pub(super) mod write_guard;

use crate::{
    db::Database,
    error::{AppError, AppResult},
    security::{
        auth::{UnlockedAuth, hash_session_token},
        identity::env,
    },
    state::AppState,
};
use activity::dispatch;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, FromRequestParts, Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, request::Parts},
    routing::{delete, get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use catalog::tools;
use rand::Rng;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Mutex, time::Instant};
use tokio::sync::Semaphore;
use uuid::Uuid;

const SCOPES: &[&str] = &[
    "monitor",
    "diagnose",
    "projects",
    "terminal",
    "operate",
    "shell",
    "files",
    "containers",
    "compose",
    "deploy",
    "database",
    "network",
    "logs",
    "cloud.read",
    "cloud.write",
    "github.read",
    "github.write",
];
fn is_cloud_scope(scope: &str) -> bool {
    matches!(scope, "cloud.read" | "cloud.write")
}
fn is_github_scope(scope: &str) -> bool {
    matches!(scope, "github.read" | "github.write")
}
static CHECKS: Semaphore = Semaphore::const_new(24);
static SLOTS: Semaphore = Semaphore::const_new(12);
#[derive(Default)]
pub(crate) struct Traffic(
    Mutex<HashMap<String, (Instant, u32)>>,
    Mutex<HashMap<String, std::sync::Weak<Semaphore>>>,
    Mutex<HashMap<String, std::sync::Weak<queue::Lane>>>,
    protocol::Inflight,
);
impl Traffic {
    fn allow(&self, id: String, max: u32) -> AppResult<()> {
        let mut counters = self.0.lock().map_err(|_| limit())?;
        counters.retain(|_, (t, _)| t.elapsed().as_secs() < 60);
        let (_, n) = counters.entry(id).or_insert((Instant::now(), 0));
        if *n >= max {
            return Err(limit());
        }
        *n += 1;
        Ok(())
    }

    pub(crate) fn slots(&self, host: &str, count: usize) -> std::sync::Arc<Semaphore> {
        let mut map = self.1.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| v.strong_count() > 0);
        if let Some(old) = map.get(host).and_then(|v| v.upgrade()) {
            return old;
        }
        let sem = std::sync::Arc::new(Semaphore::new(count));
        map.insert(host.to_string(), std::sync::Arc::downgrade(&sem));
        sem
    }
}
#[derive(Clone, Default)]
struct Key {
    workspace_proof: Option<String>,
    access: Access,
    profile: access_center::KeyProfile,
    serial: i64,
    visible_hosts: Vec<String>,
    id: String,
    generation: i64,
    owner: String,
    scopes: Vec<String>,
    hosts: Vec<String>,
    direct: bool,
    turbo_until: Option<i64>,
    turbo_epoch: Option<String>,
    oauth_client_id: Option<String>,
    oauth_token_id: Option<String>,
}
impl Key {
    fn cloud_context(&self) -> crate::api::workspaces::CloudKeyContext {
        let is_ws = self.workspace_proof.is_some();
        let raw_id = if is_ws {
            self.id
                .strip_prefix("workspace:")
                .unwrap_or(&self.id)
                .to_owned()
        } else {
            self.id.clone()
        };
        crate::api::workspaces::CloudKeyContext {
            key_kind: if is_ws { "workspace" } else { "client" }.into(),
            key_id: raw_id,
            admission: (self.generation, self.serial),
            principal: self
                .workspace_proof
                .clone()
                .unwrap_or_else(|| self.owner.clone()),
            workspace_id: if self.profile.workspace_id.is_empty() {
                "personal".into()
            } else {
                self.profile.workspace_id.clone()
            },
            service: is_ws,
            has_profile: self.profile.has_profile,
            run_mode: self.profile.run_mode.clone(),
            cloud_scope_mode: self.profile.cloud_scope_mode.clone(),
            can_read: self.allows("cloud.read"),
            can_write: self.allows("cloud.write"),
            delete_guardrail: self.profile.guardrails.delete_cloud.as_str().to_owned(),
        }
    }
    fn github_context(&self) -> github::GithubKeyContext {
        let is_ws = self.workspace_proof.is_some();
        let raw_id = if is_ws {
            self.id
                .strip_prefix("workspace:")
                .unwrap_or(&self.id)
                .to_owned()
        } else {
            self.id.clone()
        };
        github::GithubKeyContext {
            workspace_proof: self.workspace_proof.clone(),
            key_kind: if is_ws { "workspace" } else { "client" }.into(),
            key_id: raw_id,
            admission: (self.generation, self.serial),
            run_mode: self.profile.run_mode.clone(),
            allow_read_scope: self.allows("github.read"),
            allow_write_scope: self.allows("github.write"),
        }
    }
    fn allows(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
    fn writable(&self) -> bool {
        catalog::writable(self)
    }
    fn permits(&self, tool: &str, host: &str) -> bool {
        self.host(host) || (catalog::dynamic(tool) && self.visible_hosts.iter().any(|s| s == host))
    }
    fn host(&self, host: &str) -> bool {
        self.hosts.iter().any(|s| s == host)
    }
    fn target_allowed(&self, tool: &str, target: &str) -> bool {
        if tool == "cloud_api_call" {
            target.starts_with("cloud:") && self.allows("cloud.write")
        } else {
            self.host(target)
        }
    }
}
// Re-check the exact credential after any slow token exchange or vault unlock.
pub(super) async fn write_boundary(
    st: &AppState, id: String, (generation,serial): (i64,i64),
    tool: &'static str, scope: &'static str,
) -> AppResult<()> {
    st.db.with_conn(move |c| {
        let k = current(c,&id,generation,serial)?;
        if !catalog::allowed(&k,tool) || !k.allows(scope) {
            return Err(denied());
        }
        super::control::allow_write(c,&id)
    }).await
}

fn public_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() < 256
        && !value.chars().any(char::is_control)
        && crate::ai::redactor::redact_sensitive(value) == value
}
fn bad(msg: &str) -> AppError {
    AppError::BadRequest(msg.into())
}
fn unauthorized() -> AppError {
    AppError::Unauthorized("Invalid or expired OpsLink API key".into())
}
fn denied() -> AppError {
    AppError::Structured {
        status: StatusCode::FORBIDDEN,
        code: "CLIENT_SCOPE".into(),
        message: "Host or tool is outside this key's permissions".into(),
        details: Value::Null,
    }
}
fn missing_cloud_scope(scope: &str) -> AppError {
    AppError::Structured {
        status: StatusCode::FORBIDDEN,
        code: "CLIENT_SCOPE".into(),
        message: format!("Missing required permission: {scope}"),
        details: json!({"missing_scope": scope}),
    }
}
fn limit() -> AppError {
    AppError::Structured {
        status: StatusCode::TOO_MANY_REQUESTS,
        code: "CLIENT_LIMIT".into(),
        message: "Too many requests. Try later.".into(),
        details: Value::Null,
    }
}
fn stale() -> AppError {
    AppError::Conflict("Request is expired, changed or already processed".into())
}
fn origin() -> String {
    env("OPSLINK_PUBLIC_URL")
        .unwrap_or_default()
        .trim_end_matches('/')
        .to_owned()
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/clients", get(overview).post(create))
        .route("/clients/cleanup", post(retire))
        .route("/clients/{id}", delete(revoke).patch(policy::edit))
        .route("/clients/{id}/rotate", post(policy::rotate))
        .route(
            "/clients/collection",
            get(crate::security::unattended::collection_status)
                .post(crate::security::unattended::collection_manage),
        )
        .route(
            "/clients/{id}/unattended",
            get(crate::security::unattended::status).post(crate::security::unattended::manage),
        )
        .route("/clients/requests/{id}/cancel", post(policy::cancel))
        .route("/client/requests/{id}/cancel", post(policy::cancel_own))
        .route("/client/requests/{id}/output", get(policy::output))
        .route(
            "/clients/requests/{id}",
            get(activity::detail).post(actions::decide),
        )
        .route("/clients/calls", get(activity::calls))
        .route("/clients/metrics", get(activity::metrics))
        .route("/clients/{id}/turbo", post(activity::turbo))
        .route("/client/openapi.json", get(openapi))
        .route(
            "/client/mcp",
            post(oauth::mcp_legacy_post)
                .get(oauth::mcp_legacy_get)
                .delete(oauth::mcp_legacy_delete)
                .options(oauth::mcp_legacy_options),
        )
        .route("/client/openai", get(openai))
        .route("/client/gemini", get(gemini))
        .route("/client/openai/call", post(openai_call))
        .route("/client/gemini/call", post(gemini_call))
        .route("/client/tools", get(list))
        .route("/client/tools/{name}", post(call))
        .route("/client/whoami", get(whoami))
        .merge(access_center::routes())
        .merge(github::routes())
        .merge(github::operations::routes())
        .merge(oauth::admin_routes())
        .layer(DefaultBodyLimit::max(64 * 1024))
}

pub async fn reconcile(db: &Database) -> AppResult<()> {
    db.with_conn(|c|{
   github::operations::recover(c)?;
   c.execute("UPDATE client_keys SET turbo_until=NULL,turbo_epoch=NULL WHERE turbo_until IS NOT NULL",[])?;
   c.execute("DELETE FROM client_calls WHERE created<unixepoch()-2592000",[])?;
   c.execute("UPDATE client_requests SET status='rejected',phase='cancelled',finished=unixepoch(),payload='' WHERE status='running' AND phase='queued'",[])?;
   c.execute("UPDATE client_requests SET status='unknown',finished=unixepoch(),payload='' WHERE status='running'",[])?;
   cleanup(c)
 }).await
}
fn cleanup(c: &Connection) -> AppResult<()> {
    c.execute(
        "DELETE FROM client_previous WHERE valid_until<=unixepoch()",
        [],
    )?;
    c.execute("UPDATE client_requests SET status='unknown',finished=unixepoch(),payload='' WHERE status='running' AND started<unixepoch()-CASE WHEN tool='service_deploy' THEN 1300 WHEN tool='postgres_action' THEN 1100 WHEN tool='compose_action' THEN 720 ELSE 240 END",[])?;
    c.execute("UPDATE client_requests SET status='expired',finished=unixepoch(),payload='' WHERE status='pending' AND (created<=unixepoch()-600 OR key_id IN (SELECT id FROM client_keys WHERE expires<=unixepoch() OR revoked IS NOT NULL))",[])?;
    c.execute("UPDATE client_requests SET result=NULL WHERE result IS NOT NULL AND finished<unixepoch()-86400",[])?;
    c.execute("DELETE FROM client_requests WHERE finished<unixepoch()-2592000 AND key_id IN (SELECT id FROM client_keys WHERE expires<=unixepoch() OR revoked IS NOT NULL)",[])?;
    Ok(())
}
fn audit(
    c: &Connection,
    key: &str,
    owner: &str,
    tool: &str,
    host: Option<&str>,
    status: &str,
) -> AppResult<()> {
    audit_with_details(c, key, owner, tool, host, status, json!({}))
}
fn audit_with_details(
    c: &Connection,
    key: &str,
    owner: &str,
    tool: &str,
    host: Option<&str>,
    status: &str,
    mut details: Value,
) -> AppResult<()> {
    if !details.is_object() {
        details = json!({});
    }
    details["key_id"] = json!(key);
    c.prepare_cached("INSERT INTO audit_logs(timestamp,category,host_id,action,summary,status,details_json) VALUES(?,'client_api',?,?,?,?,?)")?.execute(
 params![chrono::Utc::now().to_rfc3339(),host,tool,format!("{owner} · API · {tool}"),status,details.to_string()])?;
    Ok(())
}
fn active(c: &Connection, id: &str) -> AppResult<Key> {
    load(c, id, false)
}
fn load(c: &Connection, id: &str, allow_disabled: bool) -> AppResult<Key> {
    // Bind both policy and token sequence to the same freshly read key.
    let mut query=c.prepare_cached("SELECT k.owner,k.scopes,k.direct,
        CASE WHEN k.turbo_until>unixepoch() THEN k.turbo_until END,k.turbo_epoch,k.generation,
        a.host_tags,a.tools,a.actions,a.priority,a.disabled,a.version,a.serial,p.serial AS previous
        FROM client_keys k JOIN users u ON u.username=k.owner
        LEFT JOIN client_access a ON a.key_id=k.id
        LEFT JOIN client_previous p ON p.key_id=a.key_id AND p.valid_until>unixepoch()
        WHERE k.id=? AND u.role='admin' AND u.disabled=0 AND k.revoked IS NULL AND k.expires>unixepoch()")?;
    let mut rows = query.query([id])?;
    let row = rows.next()?.ok_or_else(unauthorized)?;
    let access = Access::from_row(row, 6)?;
    let owner = row.get(0)?;
    let scopes: String = row.get(1)?;
    let direct = row.get(2)?;
    let turbo_until = row.get(3)?;
    let turbo_epoch = row.get(4)?;
    let generation = row.get(5)?;
    let hosts = c
        .prepare_cached("SELECT host_id FROM client_targets WHERE key_id=? ORDER BY host_id")?
        .query_map([id], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    if access.disabled && !allow_disabled {
        return Err(unauthorized());
    }
    let profile = access_center::load_profile(c, "client", id)?;
    Ok(Key {
        workspace_proof: None,
        serial: access.serial,
        visible_hosts: if allow_disabled {
            vec![]
        } else {
            access.visible_hosts(c, &hosts)?
        },
        access,
        profile,
        id: id.into(),
        generation,
        owner,
        scopes: serde_json::from_str(&scopes)?,
        direct,
        turbo_until,
        turbo_epoch,
        oauth_client_id: None,
        oauth_token_id: None,
        hosts,
    })
}
async fn authenticate_headers(st: &AppState, h: &HeaderMap, path: &str) -> AppResult<Key> {
    if h.get_all("authorization").iter().count() != 1 {
        return Err(unauthorized());
    }
    let raw = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|s| {
            (s.starts_with("olk_") || s.starts_with("ows_") || s.starts_with("omo_"))
                && s.len() == 47
        })
        .ok_or_else(unauthorized)?;
    let _permit = CHECKS.try_acquire().map_err(|_| limit())?;
    if raw.starts_with("omo_") {
        return oauth::authenticate_oauth_token(st, raw, h, path).await;
    }
    let digest = hash_session_token(raw);
    if raw.starts_with("ows_") {
        if path.contains("/requests/") {
            return Err(denied());
        }
        let proof = digest.clone();
        let (id, read, write, gh_read, gh_write, profile) = st
            .db
            .with_conn(move |c| {
                let (id, read, write, gh_read, gh_write) =
                    crate::api::workspaces::client_workspace_tool_scopes(c, &proof)?;
                let mut profile = access_center::load_profile(c, "workspace", &id)?;
                if !profile.has_profile {
                    if let Ok(ws) =
                        c.query_row("SELECT ws FROM ws_keys WHERE id=?", [&id], |r| r.get::<_, String>(0))
                    {
                        profile.workspace_id = ws;
                    }
                }
                Ok((id, read, write, gh_read, gh_write, profile))
            })
            .await?;
        st.client_traffic.allow(format!("cloud:{id}"), 120)?;
        let mut scopes = Vec::new();
        if read {
            scopes.push("cloud.read".into());
        }
        if write {
            scopes.push("cloud.write".into());
        }
        if gh_read {
            scopes.push("github.read".into());
        }
        if gh_write {
            scopes.push("github.write".into());
        }
        return Ok(Key {
            id: format!("workspace:{id}"),
            workspace_proof: Some(digest),
            profile,
            scopes,
            ..Key::default()
        });
    }
    let mut key = st
        .db
        .with_conn(move |c| {
            let (id, prior): (String, bool) = c
                .prepare_cached(
                    "SELECT id,0 FROM client_keys WHERE digest=?1 UNION ALL SELECT key_id,1 FROM client_previous WHERE digest=?1 AND valid_until>unixepoch()",
                )?
                .query_row([digest], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?
                .ok_or_else(unauthorized)?;
            let mut k = active(c, &id)?;
            if prior {
                k.serial = k.access.previous.ok_or_else(unauthorized)?;
            }
            c.prepare_cached(
                "UPDATE client_keys SET last_used=unixepoch() WHERE id=? AND (last_used IS NULL OR last_used<unixepoch()-60)",
            )?
            .execute([id])?;
            Ok(k)
        })
        .await?;
    if key.turbo_until.is_some()
        && (key.turbo_epoch.is_none() || key.turbo_epoch != st.vault.epoch().await)
    {
        key.turbo_until = None;
    }
    st.client_traffic.allow(format!("key:{}", key.id), 120)?;
    st.client_traffic
        .allow(format!("issuer:{}", key.owner), 720)?;
    Ok(key)
}
impl FromRequestParts<AppState> for Key {
    type Rejection = AppError;
    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> AppResult<Self> {
        authenticate_headers(st, &parts.headers, parts.uri.path()).await
    }
}

async fn whoami(State(st): State<AppState>, key: Key) -> Json<Value> {
    Json(
        json!({"api_version":"v1","server_version":env!("CARGO_PKG_VERSION"),"web_vault_unlocked":st.vault.is_unlocked().await,"capabilities":["request_state","request_cancel","output_page","history_ranges","mcp","mcp_oauth_2_1","per_key_ssh","dynamic_monitor_tags","action_scopes","key_handover","queue_priority","access_center","guardrails","dry_run","github_api"],"auth_type":if key.oauth_client_id.is_some(){"oauth"}else{"api_key"},"oauth_client_id":key.oauth_client_id,"key_id":key.id,"workspace_id":key.profile.workspace_id,"run_mode":key.profile.run_mode,"cloud_scope_mode":key.profile.cloud_scope_mode,"guardrails":key.profile.guardrails,"scopes":key.scopes,"host_ids":key.visible_hosts,"static_host_ids":key.hosts,"host_tags":key.access.host_tags,"tools":key.access.tools,"effective_tools":catalog::effective_tools(&key),"policy_version":key.access.version,"actions":key.access.actions,"priority":key.access.priority,"overlap_token":key.serial!=key.access.serial,"direct":key.direct,"turbo_until":key.turbo_until}),
    )
}
async fn list(key: Key) -> Json<Value> {
    Json(
        json!({"tools":tools(&key),"policy_version":key.access.version,
        "host_ids":key.visible_hosts,"static_host_ids":key.hosts}),
    )
}
async fn openai(
    key: Key,
    axum::extract::Query(query): axum::extract::Query<HashMap<String, String>>,
) -> AppResult<Json<Value>> {
    let chat = match query.get("format").map(String::as_str) {
        None | Some("responses") => false,
        Some("chat" | "chat_completions" | "chat.completions") => true,
        _ => return Err(bad("Invalid format. Use responses or chat")),
    };
    Ok(Json(protocol::openai(&tools(&key), chat)))
}
async fn gemini(key: Key) -> Json<Value> {
    Json(protocol::gemini(&tools(&key)))
}
async fn openapi(State(st): State<AppState>, headers: HeaderMap) -> AppResult<Json<Value>> {
    let origin = origin();
    if !origin.starts_with("https://") {
        return Err(bad("Set HTTPS server.public_url to export GPT Actions"));
    }
    if headers.get("authorization").is_some() {
        let key = authenticate_headers(&st, &headers, "/api/v1/client/openapi.json").await?;
        return Ok(Json(protocol::openapi_filtered(&origin, &tools(&key), true)));
    }
    let k = Key {
        id: String::new(),
        generation: 0,
        owner: String::new(),
        scopes: SCOPES.iter().map(|s| s.to_string()).collect(),
        hosts: vec![],
        direct: false,
        turbo_until: None,
        turbo_epoch: None,
        ..Key::default()
    };
    Ok(Json(protocol::openapi_filtered(&origin, &tools(&k), false)))
}
async fn call(
    State(st): State<AppState>,
    key: Key,
    Path(name): Path<String>,
    args: Result<Json<Value>, JsonRejection>,
) -> AppResult<Json<Value>> {
    let Json(args) =
        args.map_err(|_| bad("Expected valid JSON within the tool request size limit"))?;
    dispatch(&st, &key, "rest", &name, args).await.map(Json)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
    #[serde(default)]
    host_ids: Vec<String>,
    #[serde(default)]
    host_tags: Vec<String>,
    #[serde(default)]
    tools: Vec<String>,
    #[serde(default)]
    actions: access::Actions,
    #[serde(default = "access::normal")]
    priority: u8,
    #[serde(default = "policy::minimum")]
    scopes: Vec<String>,
    days: u32,
    #[serde(default)]
    direct: bool,
    password: String,
    #[serde(default)]
    otp: String,
}
async fn create(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(mut req): Json<Create>,
) -> AppResult<Json<Value>> {
    req.name = req.name.trim().to_owned();
    req.host_ids.sort();
    req.host_ids.dedup();
    access::normalize_scopes(&mut req.scopes);
    if req.name.is_empty()
        || req.name.len() > 100
        || req.name.chars().any(char::is_control)
        || crate::ai::redactor::redact_sensitive(&req.name) != req.name
        || !(1..=90).contains(&req.days)
    {
        return Err(bad("Invalid API key options"));
    }
    let mut access = Access {
        host_tags: req.host_tags,
        tools: req.tools,
        actions: req.actions,
        priority: req.priority,
        ..Access::default()
    };
    access.validate(&req.host_ids, &req.scopes, req.direct)?;
    super::auth::factors::recheck(&st, &auth.session, req.password, &req.otp).await?;
    let sid = auth.session.token_hash;
    let epoch = auth.session.identity.grant.ok_or(AppError::VaultLocked)?;
    let owner = auth.session.identity.username;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let token = format!("olk_{}", URL_SAFE_NO_PAD.encode(bytes));
    let digest = hash_session_token(&token);
    let hint = token[..11].to_owned();
    let id = Uuid::new_v4().to_string();
    let new_id = id.clone();
    st.db.with_conn(move|c|{
  let tx=c.unchecked_transaction()?;
  if !tx.query_row("SELECT EXISTS(SELECT 1 FROM identities i JOIN sessions s ON s.token_hash=i.token JOIN users u USING(username)
    WHERE i.token=? AND i.username=? AND i.grant_epoch=? AND u.role='admin' AND u.disabled=0 AND unixepoch(s.expires_at)>unixepoch())",
    params![sid,owner,epoch],|r|r.get::<_,bool>(0))?{return Err(unauthorized());}
  let n:i64=tx.query_row("SELECT count(*) FROM client_keys WHERE owner=? AND expires>unixepoch() AND revoked IS NULL",[&owner],|r|r.get(0))?;
  if n>=40{return Err(bad("Revoke unused keys before creating more"));}
  tx.execute("INSERT INTO client_keys(id,owner,name,digest,hint,scopes,direct,expires) VALUES(?,?,?,?,?,?,?,unixepoch()+?*86400)",params![id,owner,req.name,digest,hint,json!(req.scopes).to_string(),req.direct,req.days])?;
  access.save(&tx,&id)?;
  for h in req.host_ids{
    if tx.execute("INSERT INTO client_targets SELECT ?,id FROM hosts WHERE id=?",params![id,h])?!=1{return Err(bad("Unknown host"));}
  }
  audit(&tx,&id,&owner,"key.create",None,"ok")?;tx.commit()?;Ok(())
 }).await?;
    Ok(Json(json!({"id":new_id,"token":token})))
}
async fn revoke(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username;
    let revoked_id = id.clone();
    st.db.with_conn(move|c|{
 let tx=c.unchecked_transaction()?;
 if tx.execute("UPDATE client_keys SET revoked=unixepoch() WHERE owner=? AND id=? AND revoked IS NULL",params![owner,id])?!=1{return Err(stale())}
 audit(&tx,&id,&owner,"key.revoke",None,"ok")?;tx.commit()?;Ok(())
 }).await?;
    st.unattended.revoke(&revoked_id).await;
    actions::notify();
    Ok(Json(json!({"revoked":true})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Retire {
    ids: Vec<String>,
}

pub(super) fn cleanup_ids(ids: &mut [String]) -> AppResult<()> {
    ids.sort_unstable();
    if !(1..=100).contains(&ids.len())
        || ids.iter().any(|id| !public_id(id))
        || ids.windows(2).any(|pair| pair[0] == pair[1])
    {
        return Err(bad("Choose 1 to 100 distinct inactive keys"));
    }
    Ok(())
}

// Persist an inert owner/id row. Physically deleting it would cascade through
// client_calls and client_requests, removing the audit trail and task history.
async fn retire(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(mut req): Json<Retire>,
) -> AppResult<Json<Value>> {
    cleanup_ids(&mut req.ids)?;
    let owner = auth.session.identity.username;
    let sid = auth.session.token_hash;
    let epoch = auth.session.identity.grant.ok_or(AppError::VaultLocked)?;
    let ids = st.db.with_conn(move |c| {
        let tx = c.unchecked_transaction()?;
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM identities i JOIN sessions s ON s.token_hash=i.token
             JOIN users u USING(username) WHERE i.token=? AND i.username=? AND i.grant_epoch=?
             AND u.role='admin' AND u.disabled=0 AND unixepoch(s.expires_at)>unixepoch())",
            params![sid,owner,epoch], |r| r.get::<_,bool>(0),
        )? {
            return Err(denied());
        }
        for id in &req.ids {
            if tx.execute(
                "UPDATE client_keys SET revoked=coalesce(revoked,unixepoch()),name='[deleted]',
                 hint='',digest='deleted:'||id,scopes='[]',direct=0,generation=generation+1
                 WHERE owner=?1 AND id=?2 AND digest<>'deleted:'||id
                   AND (revoked IS NOT NULL OR expires<=unixepoch())
                   AND NOT EXISTS(SELECT 1 FROM client_requests WHERE key_id=?2 AND status='running')",
                params![owner,id],
            )? != 1 {
                return Err(stale());
            }
            tx.execute("DELETE FROM client_targets WHERE key_id=?", [id])?;
            tx.execute("DELETE FROM client_access WHERE key_id=?", [id])?;
            tx.execute("UPDATE project_releases SET session_hash=NULL WHERE status='planned' AND session_hash=?",
                       [format!("client:{id}")])?;
            audit(&tx,id,&owner,"key.delete",None,"ok")?;
        }
        tx.commit()?;
        Ok(req.ids)
    }).await?;
    for id in &ids {
        st.unattended.revoke(id).await;
    }
    actions::notify();
    Ok(Json(json!({"deleted":ids.len()})))
}

async fn overview(State(st): State<AppState>, auth: UnlockedAuth) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username;
    let grant = auth.session.identity.grant;
    let _ = crate::api::workspaces::migrate_legacy_cloudflare_keys(&st, &owner).await;
    let (keys,mut requests,cloud_accounts)=st.db.with_conn(move|c|{
  cleanup(c)?;
  let rows=c.prepare("SELECT id,name,k.hint,json(scopes),direct,created,expires,last_used,revoked,(SELECT json_group_array(host_id) FROM client_targets WHERE key_id=k.id),CASE WHEN turbo_until>unixepoch() AND revoked IS NULL AND turbo_epoch=?2 THEN turbo_until END,
      coalesce(a.host_tags,'[]'),coalesce(a.tools,'[]'),coalesce(a.actions,'{}'),coalesce(a.priority,1),coalesce(a.disabled,0),coalesce(a.version,0),p.valid_until,p.hint
      FROM client_keys k LEFT JOIN client_access a ON a.key_id=k.id LEFT JOIN client_previous p ON p.key_id=k.id AND p.valid_until>unixepoch() WHERE owner=?1 AND k.digest<>'deleted:'||k.id ORDER BY revoked IS NULL AND expires>unixepoch() DESC,created DESC LIMIT 100")?
    .query_map(params![owner,grant],|r|{
      let scopes_raw: String = r.get(3)?;
      let tools_raw: String = r.get(12)?;
      let scopes_vec: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();
      let tools_vec: Vec<String> = serde_json::from_str(&tools_raw).unwrap_or_default();
      let preview = Key {
          scopes: scopes_vec.clone(),
          access: Access {
              tools: tools_vec.clone(),
              ..Access::default()
          },
          ..Key::default()
      };
      let eff = catalog::effective_tools(&preview);
      Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"hint":r.get::<_,String>(2)?,
      "host_tags":serde_json::from_str::<Value>(&r.get::<_,String>(11)?).unwrap_or_default(),
      "tools":tools_vec,"effective_tools":eff,
      "actions":serde_json::from_str::<Value>(&r.get::<_,String>(13)?).unwrap_or_default(),
      "priority":r.get::<_,u8>(14)?,"disabled":r.get::<_,bool>(15)?,"version":r.get::<_,i64>(16)?,
      "previous_until":r.get::<_,Option<i64>>(17)?,"previous_hint":r.get::<_,Option<String>>(18)?,
      "turbo_until":r.get::<_,Option<i64>>(10)?,"scopes":scopes_vec,"direct":r.get::<_,bool>(4)?,"created":r.get::<_,i64>(5)?,"expires":r.get::<_,i64>(6)?,"last_used":r.get::<_,Option<i64>>(7)?,"revoked":r.get::<_,Option<i64>>(8)?,"host_ids":serde_json::from_str::<Value>(&r.get::<_,String>(9)?).unwrap_or_default()}))})?.collect::<rusqlite::Result<Vec<_>>>()?;
  let items=c.prepare("SELECT r.id,k.name,r.host_id,r.tool,r.status,r.created,r.request_id,r.payload,r.key_id,r.mode,r.phase,r.svc,r.wait_ms,coalesce(a.priority,1) FROM client_requests r JOIN client_keys k ON k.id=r.key_id LEFT JOIN client_admissions a ON a.task_id=r.id WHERE k.owner=? ORDER BY r.status='pending' DESC,r.created DESC LIMIT 80")?
   .query_map([&owner],|r|Ok(json!({"id":r.get::<_,String>(0)?,"key_name":r.get::<_,String>(1)?,"host_id":r.get::<_,String>(2)?,"tool":r.get::<_,String>(3)?,"status":r.get::<_,String>(4)?,"created":r.get::<_,i64>(5)?,"request_id":r.get::<_,String>(6)?,"payload":r.get::<_,String>(7)?,"key_id":r.get::<_,String>(8)?,"mode":r.get::<_,String>(9)?,"phase":r.get::<_,Option<String>>(10)?,"svc":r.get::<_,bool>(11)?,"queue_ms":r.get::<_,Option<i64>>(12)?,"priority":r.get::<_,u8>(13)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
  let cloud_accounts = crate::api::workspaces::client_cloud_accounts(c, &owner, false, true, &json!({}))
      .ok()
      .and_then(|v| v.get("accounts").cloned())
      .unwrap_or_else(|| json!([]));
  Ok((rows,items,cloud_accounts))
 }).await?;
    for r in &mut requests {
        let payload = r["payload"].take();
        r["state"] = policy::state(r);
        if r["status"] == "pending" {
            let id = r["id"].as_str().unwrap_or_default();
            let Ok(scope) = policy::for_record(&st, r).await else {
                r["result_locked"] = json!(true);
                continue;
            };
            let Ok(raw) = scope
                .vault
                .decrypt(
                    format!("client:{id}").as_bytes(),
                    payload.as_str().unwrap_or_default(),
                )
                .await
            else {
                r["result_locked"] = json!(true);
                continue;
            };
            let mut value: Value = serde_json::from_str(&raw)?;
            if let Some(cmd) = value["command"].as_str() {
                value["command"] = json!(crate::ai::redactor::redact_sensitive(cmd));
            }
            if r["tool"] == "cloud_api_call" {
                crate::api::workspaces::redact_json(&mut value);
            }
            r["arguments"] = value;
        }
    }
    Ok(Json(
        json!({"authenticated":true,"vault_unlocked":true,"keys":keys,"requests":requests,"cloud_workspace":"personal","cloud_accounts":cloud_accounts,"origin":origin(),"server_time":chrono::Utc::now().timestamp()}),
    ))
}

// Accept a single tool event, never an untrusted transcript or a client-supplied identity.
async fn openai_call(
    State(st): State<AppState>,
    key: Key,
    Json(body): Json<Value>,
) -> AppResult<Json<Value>> {
    let (call, id, chat) = match body["type"].as_str() {
        Some("function_call") => (&body, &body["call_id"], false),
        Some("function") => (&body["function"], &body["id"], true),
        _ => {
            return Err(bad(
                "Expected an OpenAI function_call or Chat Completions tool_call",
            ));
        }
    };
    let id = id
        .as_str()
        .filter(|s| public_id(s))
        .ok_or_else(|| bad("Missing call ID"))?;
    let args = serde_json::from_str(
        call["arguments"]
            .as_str()
            .ok_or_else(|| bad("Expected JSON arguments"))?,
    )
    .map_err(|_| bad("Invalid JSON arguments"))?;
    let result = dispatch(&st, &key, "openai", catalog::arg(call, "name"), args).await?;
    Ok(Json(if chat {
        json!({"role":"tool","tool_call_id":id,"content":result.to_string()})
    } else {
        json!({"type":"function_call_output","call_id":id,"output":result.to_string()})
    }))
}
async fn gemini_call(
    State(st): State<AppState>,
    key: Key,
    Json(body): Json<Value>,
) -> AppResult<Json<Value>> {
    let call = body.get("functionCall").unwrap_or(&body);
    if call["id"].as_str().is_some_and(|id| !public_id(id)) {
        return Err(bad("Invalid call ID"));
    }
    let name = catalog::arg(call, "name");
    let result = dispatch(
        &st,
        &key,
        "gemini",
        name,
        call.get("args").cloned().unwrap_or(json!({})),
    )
    .await?;
    let mut response = json!({"name":name,"response":result});
    if let Some(id) = call["id"].as_str() {
        response["id"] = json!(id)
    }
    Ok(Json(json!({"functionResponse":response})))
}
