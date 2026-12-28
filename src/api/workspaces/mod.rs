//! Explicit tenants. A workspace key never authenticates the legacy controller.
use crate::{
    error::{AppError, AppResult},
    security::auth::{AuthSession, hash_session_token},
    state::AppState,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, FromRequestParts, Path, Query, State},
    http::{StatusCode, request::Parts},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::Rng;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
mod accounts;
mod cloud;
pub(super) use cloud::client::{
    CloudCallPlan, CloudKeyContext, client_cloud_accounts, client_cloud_accounts_v2,
    client_cloud_auth, client_workspace_tool_scopes, execute_cloud_call_v2,
    load_account_for_sealing, prepare_cloud_call_v2, redact_json,
};
pub(super) use cloud::migrate_legacy_cloudflare_keys;
pub(crate) mod failover;
pub(crate) mod iam;
pub(in crate::api) use iam::iam_check;
pub(in crate::api) mod integrations;
mod inventory;
mod plans;
mod records;
fn field<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_default()
}
pub(crate) use accounts::revoke_held;
pub use plans::worker;
pub(in crate::api) use records::append as append_audit;
pub use records::verify_archive;

type Reply = AppResult<Json<Value>>;
fn bad(reason: &str) -> AppError {
    AppError::BadRequest(reason.into())
}
fn conflict() -> AppError {
    AppError::Conflict("Stale, duplicate or changed resource. Refresh the workspace.".into())
}
pub(crate) fn denied() -> AppError {
    AppError::Structured {
        status: StatusCode::FORBIDDEN,
        code: "WORKSPACE_SCOPE".into(),
        message: "Not authorized for this workspace, group or operation".into(),
        details: Value::Null,
    }
}
fn invalid() -> AppError {
    AppError::Unauthorized("Invalid or expired workspace credential".into())
}
fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
fn uid() -> String {
    Uuid::new_v4().to_string()
}
fn text(v: &str, n: usize) -> AppResult<&str> {
    if v.trim() != v
        || v.is_empty()
        || v.len() > n
        || v.chars().any(char::is_control)
        || crate::ai::redactor::redact_sensitive(v) != v
    {
        return Err(bad("Missing, sensitive or invalid text"));
    }
    Ok(v)
}
fn token(prefix: &str) -> String {
    let mut data = [0u8; 32];
    rand::rng().fill_bytes(&mut data);
    format!("{prefix}_{}", URL_SAFE_NO_PAD.encode(data))
}
fn list(v: &str) -> AppResult<Vec<String>> {
    Ok(serde_json::from_str(v)?)
}
fn many<P: rusqlite::Params>(c: &Connection, q: &str, p: P) -> AppResult<Vec<Value>> {
    let mut stmt = c.prepare_cached(q)?;
    let data = stmt
        .query_map(p, |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    data.iter().map(|v| Ok(serde_json::from_str(v)?)).collect()
}

const ALL: &[&str] = &[
    "inventory.read",
    "inventory.manage",
    "monitor.read",
    "cloud.read",
    "cloud.write",
    "cloud.sync",
    "cloud.propose",
    "cloud.manage",
    "github.read",
    "github.write",
    "audit.read",
    "team.manage",
    "keys.manage",
    "plan.read",
    "plan.create",
    "plan.approve",
    "policy.manage",
    "events.read",
];
const SAFE: &[&str] = &[
    "inventory.read",
    "monitor.read",
    "events.read",
    "cloud.read",
    "cloud.write",
    "cloud.sync",
    "cloud.propose",
    "github.read",
    "github.write",
    "plan.read",
    "plan.create",
];
const ROLES: &[&str] = &[
    "owner",
    "admin",
    "operator",
    "developer",
    "viewer",
    "auditor",
];
fn permissions(c: &Connection, ws: &str, role: &str) -> AppResult<Vec<String>> {
    // Before v32 "developer" was an available custom name. Never replace an
    // existing definition with the broader built-in permissions.
    if role == "developer"
        && let Some(raw) = c
            .query_row(
                "SELECT permissions FROM ws_roles WHERE ws=? AND name=?",
                params![ws, role],
                |r| r.get::<_, String>(0),
            )
            .optional()?
    {
        return list(&raw);
    }
    let allowed: &[&str] = match role {
        "owner" => ALL,
        "admin" => &[
            "inventory.read",
            "inventory.manage",
            "monitor.read",
            "cloud.read",
            "cloud.write",
            "cloud.manage",
            "cloud.sync",
            "cloud.propose",
            "github.read",
            "github.write",
            "audit.read",
            "team.manage",
            "keys.manage",
            "plan.read",
            "plan.create",
            "plan.approve",
            "events.read",
        ],
        "operator" => &[
            "inventory.read",
            "monitor.read",
            "plan.read",
            "plan.create",
            "events.read",
            "cloud.read",
            "github.read",
        ],
        "developer" => &[
            "inventory.read",
            "monitor.read",
            "events.read",
            "github.read",
            "github.write",
            "plan.read",
            "plan.create",
        ],
        "viewer" => &["inventory.read", "monitor.read", "events.read"],
        "auditor" => &["inventory.read", "events.read", "audit.read", "plan.read"],
        _ => {
            return list(
                &c.query_row(
                    "SELECT permissions FROM ws_roles WHERE ws=? AND name=?",
                    params![ws, role],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .ok_or_else(denied)?,
            );
        }
    };
    Ok(allowed.iter().map(|s| s.to_string()).collect())
}
#[derive(Clone)]
pub(crate) struct Actor {
    pub name: String,
    pub session: Option<AuthSession>,
    proof: Option<String>,
}
#[derive(Clone)]
struct Access {
    role: String,
    permissions: Vec<String>,
    groups: Vec<String>,
    hosts: Vec<String>,
}
impl Access {
    fn permits(&self, cap: &str) -> bool {
        self.permissions.iter().any(|s| s == cap)
    }
    fn group(&self, g: &str) -> bool {
        self.groups.is_empty() || self.groups.iter().any(|s| s == g)
    }
    fn resource(&self, g: &str, kind: &str, external: &str) -> bool {
        self.group(g)
            && (!external.starts_with("legacy:") || self.role == "owner")
            && (self.hosts.is_empty() || kind == "host" && self.hosts.iter().any(|s| s == external))
            && (!kind.starts_with("cloud_") || self.permits("cloud.read"))
    }
}
fn machine(c: &Connection, d: &str, source: &str) -> AppResult<String> {
    let kid=c.query_row("SELECT k.id FROM ws_keys k JOIN ws_services s ON k.ws=s.ws AND k.service_id=s.id
 WHERE (k.digest=?1 OR (k.previous=?1 AND k.overlap_until>unixepoch())) AND k.disabled=0 AND k.revoked IS NULL AND s.disabled=0 AND k.expires>unixepoch()",[d],|r|r.get::<_,String>(0)).optional()?.ok_or_else(invalid)?;
    crate::api::client_api::verify_workspace_issuer(c, &kid, d)?;
    c.execute("UPDATE ws_keys SET last_source=?,last_used=unixepoch() WHERE id=? AND coalesce(last_used,0)<unixepoch()-60",params![source,kid])?;
    Ok(kid)
}
impl FromRequestParts<AppState> for Actor {
    type Rejection = AppError;
    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> AppResult<Self> {
        let mut auths = parts.headers.get_all("authorization").iter();
        let actor = if let Some(header) = auths.next() {
            if auths.next().is_some() {
                return Err(invalid());
            }
            let raw = header
                .to_str()
                .ok()
                .and_then(|s| s.strip_prefix("Bearer "))
                .filter(|s| s.starts_with("ows_") && s.len() == 47)
                .ok_or_else(invalid)?;
            let d = hash_session_token(raw);
            let copy = d.clone();
            let source = format!(
                "{} {}",
                parts.method,
                parts
                    .extensions
                    .get::<axum::extract::MatchedPath>()
                    .map(|p| p.as_str())
                    .unwrap_or("workspace")
            );
            let key = st.db.with_conn(move |c| machine(c, &copy, &source)).await?;
            Self {
                name: format!("machine:{key}"),
                session: None,
                proof: Some(d),
            }
        } else {
            let session = AuthSession::from_request_parts(parts, st).await?;
            Self {
                name: session.identity.username.clone(),
                session: Some(session),
                proof: None,
            }
        };
        st.workspace_limits.take(&actor.name, 180)?;
        Ok(actor)
    }
}
#[derive(Default)]
pub(crate) struct Limits(
    std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, usize)>>,
);
impl Limits {
    fn take(&self, id: &str, max: usize) -> AppResult<()> {
        let mut slots = self.0.lock().unwrap_or_else(|e| e.into_inner());
        slots.retain(|_, v| v.0.elapsed().as_secs() < 60);
        let slot = slots
            .entry(id.to_string())
            .or_insert((std::time::Instant::now(), 0));
        if slot.1 >= max {
            return Err(AppError::Structured {
                status: StatusCode::TOO_MANY_REQUESTS,
                code: "WORKSPACE_LIMIT".into(),
                message: "Workspace rate limit reached".into(),
                details: Value::Null,
            });
        }
        slot.1 += 1;
        Ok(())
    }
}
fn access(c: &Connection, a: &Actor, w: &str) -> AppResult<Access> {
    if let Some(k) = a.name.strip_prefix("machine:") {
        let proof = a.proof.as_deref().ok_or_else(invalid)?;
        crate::api::client_api::verify_workspace_issuer(c, k, proof)?;
        let row=c.query_row("SELECT k.permissions,k.group_ids,k.host_ids,s.permissions,s.group_ids FROM ws_keys k JOIN ws_services s ON s.ws=k.ws AND s.id=k.service_id
 WHERE k.ws=? AND k.id=? AND k.disabled=0 AND k.revoked IS NULL AND k.expires>unixepoch() AND s.disabled=0
 AND (k.digest=? OR (k.previous=? AND k.overlap_until>unixepoch()))",params![w,k,proof,proof],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?))).optional()?.ok_or_else(denied)?;
        let mut permissions = list(&row.0)?;
        let ceiling = list(&row.3)?;
        permissions.retain(|p| ceiling.contains(p) && SAFE.contains(&p.as_str()));
        iam::service_caps(c, w, &mut permissions)?;
        let groups = list(&row.1)?;
        let upper = list(&row.4)?;
        if groups.is_empty() || !groups.iter().all(|g| upper.contains(g)) {
            return Err(denied());
        }
        return Ok(Access {
            role: "service".into(),
            permissions,
            groups,
            hosts: list(&row.2)?,
        });
    }
    let sid = a.session.as_ref().map(|s| &s.token_hash);
    if iam::managed(c, w)? {
        if let Some(token) = sid
            && !c
                .prepare_cached(
                    "SELECT 1 FROM identities i JOIN sessions s ON i.token=s.token_hash
            WHERE i.username=? AND i.token=? AND unixepoch(s.expires_at)>unixepoch()",
                )?
                .exists(params![a.name, token])?
        {
            return Err(denied());
        }
        return Ok(iam::evaluate(c, w, &a.name)?.access);
    }
    let (role,groups)=c.query_row("SELECT CASE WHEN m.ws='personal' AND u.role!='admin' AND m.role='owner' THEN 'viewer' ELSE m.role END,m.group_ids FROM ws_members m JOIN users u ON u.username=m.username WHERE m.ws=?1 AND m.username=?2 AND m.disabled=0 AND u.disabled=0
 AND (?3 IS NULL OR EXISTS(SELECT 1 FROM identities i JOIN sessions s ON i.token=s.token_hash WHERE i.username=?2 AND i.token=?3 AND unixepoch(s.expires_at)>unixepoch()))",
 params![w,a.name,sid],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).optional()?.ok_or_else(denied)?;
    Ok(Access {
        permissions: permissions(c, w, &role)?,
        role,
        groups: list(&groups)?,
        hosts: vec![],
    })
}
fn require(
    c: &Connection,
    actor: &Actor,
    ws: &str,
    permission: &str,
    group: Option<&str>,
) -> AppResult<()> {
    let a = access(c, actor, ws)?;
    if !a.permits(permission) || group.is_some_and(|g| !a.group(g)) {
        return Err(denied());
    }
    if !a.hosts.is_empty()
        && permission.starts_with("cloud.")
        && !matches!(permission, "cloud.read" | "cloud.write")
    {
        return Err(denied());
    }
    Ok(())
}
async fn platform(st: &AppState, a: &Actor) -> AppResult<()> {
    let s = a
        .session
        .as_ref()
        .filter(|s| s.identity.role == "admin")
        .ok_or_else(denied)?;
    if !s.identity.unlocked(st).await {
        return Err(AppError::VaultLocked);
    }
    Ok(())
}
fn audit(
    c: &Connection,
    a: &Actor,
    w: &str,
    op: &str,
    resource: &str,
    result: &str,
) -> AppResult<()> {
    records::append(c, &a.name, w, op, resource, result)
}
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(accounts::index).post(accounts::create))
        .route(
            "/openapi.json",
            get(|| async {
                static SPEC: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
                    let raw = include_str!("../../../docs/3.0.2/workspaces.openapi.json");
                    if let Ok(mut doc) = serde_json::from_str::<Value>(raw) {
                        if let Some(info) = doc.get_mut("info").and_then(Value::as_object_mut) {
                            info.insert("version".into(), json!(env!("CARGO_PKG_VERSION")));
                        }
                        if let Ok(text) = serde_json::to_string(&doc) {
                            return text;
                        }
                    }
                    raw.to_owned()
                });
                ([("content-type", "application/json")], SPEC.as_str())
            }),
        )
        .route("/join", post(accounts::join))
        .route("/{id}", get(accounts::detail))
        .route("/{id}/members", post(accounts::members))
        .route("/{id}/roles", post(accounts::roles))
        .route("/{id}/services", post(accounts::services))
        .route("/{id}/keys", post(accounts::keys))
        .route("/{id}/groups", post(inventory::groups))
        .route(
            "/{id}/resources",
            get(inventory::read).post(inventory::upsert),
        )
        .route("/{id}/links", post(inventory::link))
        .route("/{id}/stream", get(inventory::stream))
        .route("/{id}/versions/{resource}", get(plans::versions))
        .route("/{id}/monitor", get(inventory::monitor))
        .route("/{id}/audit", get(records::history))
        .route("/{id}/events", get(records::events))
        .route("/{id}/policy", post(plans::policy))
        .route("/{id}/plans", get(plans::index).post(plans::propose))
        .route("/{id}/plans/{plan}", post(plans::decide))
        .route("/{id}/bindings", post(plans::bind))
        .merge(integrations::routes())
        .merge(cloud::routes())
        .merge(failover::routes())
        .merge(plans::workflow::routes())
        .layer(DefaultBodyLimit::max(65536))
}
