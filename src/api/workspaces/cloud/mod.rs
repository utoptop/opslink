//! Cloud inventory and approval-bound provider operations. A sync is published in one transaction only after every page succeeds.
pub(in crate::api) mod client;
mod metadata;
use metadata::{Expiry, ModeId, mode, providers};
mod providers;
mod scheduler;
pub(super) mod writes;
pub(crate) use scheduler::spawn;
mod store;
#[cfg(test)]
mod tests;
mod transport;
use super::{Actor, audit, denied, require};
use crate::{
    error::{AppError, AppResult},
    security::{unattended, vault::VaultManager},
    state::AppState,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State, rejection::JsonRejection},
    routing::{get, post},
};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

const MAX_RESOURCES: usize = 2500;
static SYNC: Semaphore = Semaphore::const_new(3);
// Resolve the source independently of the caller-supplied account ID.
// Preserve historical explicit shares, but never bridge managed organizations.
fn share_visible(c:&Connection,source:&str,id:&str,target:&str)->AppResult<bool> {
    if source=="personal" {
        return Ok(!c.prepare("SELECT 1 FROM iam_cloud_owners o LEFT JOIN users u ON o.creator=u.username
            WHERE o.ws='personal' AND o.account_id=? AND (u.username IS NULL OR u.disabled=1 OR u.role<>'admin')")?
            .exists([id])?);
    }
    if !super::iam::managed(c,source)? && !super::iam::managed(c,target)? { return Ok(true); }
    Ok(c.prepare("SELECT 1 FROM iam_spaces a JOIN iam_spaces b ON a.org=b.org
        WHERE a.ws=? AND b.ws=? AND a.paused=0 AND b.paused=0")?.exists(params![source,target])?)
}

// Both sharing routes authorize the source and target. An incoming reference
// cannot be reshared, nor can it shadow an account with the same identifier.
pub(super) fn check_share(
    c: &Connection, actor: &Actor, source: &str, id: &str, target: &str, group: &str, write: bool,
) -> AppResult<()> {
    if source == target || actor.session.is_none() { return Err(denied()); }
    if source == "personal" {
        if !super::integrations::cloud_owner(c,id,&actor.name)? { return Err(denied()); }
    }
    if !share_visible(c,source,id,target)? { return Err(denied()); }
    require(c,actor,target,"cloud.manage",Some(group))?;
    if write { require(c,actor,target,"cloud.write",Some(group))?; }
    if !c.prepare("SELECT 1 FROM ws_groups WHERE ws=? AND id=?")?.exists(params![target,group])?
        || c.prepare("SELECT 1 FROM ws_cloud_accounts WHERE ws=?1 AND id=?2
             UNION ALL SELECT 1 FROM ws_cloud_shares WHERE target_ws=?1 AND account_id=?2 AND owner_ws<>?3")?
            .exists(params![target,id,source])? {
        return Err(denied());
    }
    if let Some(previous)=c.query_row(
        "SELECT target_group_id FROM ws_cloud_shares WHERE owner_ws=? AND account_id=? AND target_ws=?",
        params![source,id,target],|r|r.get::<_,String>(0)).optional()? {
        require(c,actor,target,"cloud.manage",Some(&previous))?;
    }
    Ok(())
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/{id}/cloud", get(list).post(create))
        .route("/{id}/cloud/test", post(test_credentials))
        .route("/{id}/cloud/migrate", post(manage_migration))
        .route("/{id}/cloud/{account}", get(detail).post(update))
        .layer(DefaultBodyLimit::max(12 * 1024))
}
fn bad() -> AppError {
    AppError::BadRequest(
        "Check cloud provider, region, credentials, expiry and requested features".into(),
    )
}
fn conflict() -> AppError {
    AppError::Conflict("Cloud account changed, duplicated or syncing. Refresh first.".into())
}
fn busy() -> AppError {
    AppError::Structured {
        status: axum::http::StatusCode::TOO_MANY_REQUESTS,
        code: "CLOUD_LIMIT".into(),
        message: "Cloud sync limit. Check next_sync and retry later.".into(),
        details: Value::Null,
    }
}
fn upstream() -> AppError {
    AppError::Upstream(
        "Cloud request failed. Check region, credentials and permission for this operation.".into(),
    )
}
fn shape() -> AppError {
    AppError::Upstream(
        "Unsupported, inconsistent or oversized cloud inventory. Previous snapshot retained."
            .into(),
    )
}
#[derive(Default, Deserialize, Serialize, Zeroize)]
#[serde(deny_unknown_fields)]
#[zeroize(drop)]
struct Credential {
    #[serde(default)]
    key: String,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    customer: String,
}
impl Credential {
    fn check(&self, provider: &str, region: &str, expires: Option<i64>) -> AppResult<()> {
        let connector = mode(provider, region)?;
        let needs_expiry = match connector.expiry {
            Expiry::Optional => false,
            Expiry::Required => true,
            Expiry::WithToken => !self.token.is_empty(),
        };
        if needs_expiry && expires.is_none() {
            return Err(bad());
        }
        let valid =
            |s: &str| (8..=4096).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic());
        if expires.is_some_and(|ts| ts <= Utc::now().timestamp() || ts > 253402300799) {
            return Err(bad());
        }
        let good = match connector.id {
            ModeId::Cloudflare | ModeId::NetcupScp => {
                valid(&self.token)
                    && self.key.is_empty()
                    && self.secret.is_empty()
                    && self.customer.is_empty()
            }
            ModeId::NetcupCcp => {
                valid(&self.key)
                    && valid(&self.secret)
                    && self.token.is_empty()
                    && (1..=20).contains(&self.customer.len())
                    && self.customer.bytes().all(|b| b.is_ascii_digit())
            }
            ModeId::Aliyun | ModeId::Tencent => {
                valid(&self.key)
                    && self.key.len() <= 128
                    && self.key.bytes().all(|b| b.is_ascii_alphanumeric())
                    && valid(&self.secret)
                    && self.customer.is_empty()
                    && (self.token.is_empty() || valid(&self.token))
            }
        };
        if good { Ok(()) } else { Err(bad()) }
    }
    fn contains(&self, s: &str) -> bool {
        [&self.key, &self.secret, &self.token]
            .iter()
            .any(|v| !v.is_empty() && s.contains(v.as_str()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
    group_id: String,
    provider: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    account_id: String,
    #[serde(default)]
    token_type: String,
    credential: Credential,
    expires: Option<i64>,
    #[serde(default)]
    extra: Vec<String>,
}
fn check_name(s: &str) -> AppResult<()> {
    if s.is_empty()
        || s.len() > 96
        || s.trim() != s
        || s.chars().any(char::is_control)
        || crate::ai::redactor::redact_sensitive(s) != s
    {
        Err(bad())
    } else {
        Ok(())
    }
}
impl Create {
    fn validate(&mut self) -> AppResult<()> {
        check_name(&self.name)?;
        if self.provider == "cloudflare" {
            if self.account_id.is_empty() && !self.region.is_empty() {
                self.account_id = std::mem::take(&mut self.region);
            } else {
                self.region.clear();
            }
            self.account_id = self.account_id.trim().to_owned();
        }
        if self.credential.contains(&self.name)
            || self.credential.contains(&self.region)
            || self.credential.contains(&self.account_id)
        {
            return Err(bad());
        }
        self.credential
            .check(&self.provider, &self.region, self.expires)?;
        let connector = mode(&self.provider, &self.region)?;
        if self
            .extra
            .iter()
            .any(|s| !connector.optional.contains(&s.as_str()))
        {
            return Err(bad());
        }
        self.extra.sort();
        self.extra.dedup();
        let r = &self.region;
        let aid = &self.account_id;
        let label = |p: &str| {
            !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        let valid = match connector.id {
            ModeId::Cloudflare => {
                if !matches!(self.token_type.as_str(), "" | "user" | "account") {
                    return Err(bad());
                }
                let requires_aid = self.token_type == "account"
                    || self.credential.token.starts_with("cfat_")
                    || self.extra.iter().any(|s| s == "r2");
                if requires_aid && aid.is_empty() {
                    return Err(AppError::BadRequest(
                        "账户级 Cloudflare Token（cfat_）或启用 R2 时必须填写 32 位 Cloudflare Account ID".into(),
                    ));
                }
                r.is_empty()
                    && ((aid.is_empty() && !requires_aid)
                        || (aid.len() == 32 && aid.bytes().all(|b| b.is_ascii_hexdigit())))
            }
            ModeId::NetcupCcp => {
                aid.is_empty() && r.len() <= 253 && r.contains('.') && r.split('.').all(label)
            }
            ModeId::NetcupScp => aid.is_empty(),
            ModeId::Aliyun | ModeId::Tencent => {
                aid.is_empty() && r.len() <= 40 && r.contains('-') && label(r)
            }
        };
        if !valid {
            return Err(bad());
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize, Clone)]
struct CloudShare {
    target_ws: String,
    target_group_id: String,
    allow_write: bool,
    granted_by: String,
    created_at: i64,
}

#[derive(Deserialize, Serialize, Clone)]
struct Account {
    ws: String,
    id: String,
    group_id: String,
    name: String,
    provider: String,
    region: String,
    #[serde(default)]
    account_id: String,
    extra: Vec<String>,
    enabled: bool,
    version: i64,
    expires: Option<i64>,
    last_sync: Option<i64>,
    next_sync: i64,
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
    delegated: bool,
    service_id: Option<String>,
    interval_secs: i64,
    scheduled_at: Option<i64>,
    count: i64,
    summary: Value,
    #[serde(default)]
    shared: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_ws: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shared_allow_write: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    shares: Vec<CloudShare>,
}
impl Account {
    fn aad(&self) -> String {
        // Keep AAD identical across v23->v24 migration when Cloudflare account_id moved out of region.
        let scope_id = if self.provider == "cloudflare" {
            &self.account_id
        } else {
            &self.region
        };
        json!([
            "opslink-cloud-v1",
            self.ws,
            self.id,
            self.group_id,
            self.provider,
            scope_id,
            self.extra,
            self.expires
        ])
        .to_string()
    }
    fn live(&self) -> AppResult<()> {
        if self.enabled && self.expires.is_none_or(|t| t > Utc::now().timestamp()) {
            Ok(())
        } else {
            Err(denied())
        }
    }
    // Derive a separate scoped key. Never persist a service key or a Web vault key.
    async fn service(&self, st: &AppState) -> AppResult<VaultManager> {
        use ring::hkdf::{HKDF_SHA256, Salt};
        let mut key = Zeroizing::new([0u8; 32]);
        let binding = json!([self.aad(), self.service_id, self.interval_secs]).to_string();
        Salt::new(HKDF_SHA256, b"OpsLink.cloud.inventory.read.v1")
            .extract(&*unattended::root(st).await?)
            .expand(&[binding.as_bytes()], HKDF_SHA256)
            .map_err(|_| AppError::VaultLocked)?
            .fill(&mut *key)
            .map_err(|_| AppError::VaultLocked)?;
        Ok(VaultManager::service(key))
    }
}

use super::platform as unlocked;
async fn list(
    State(st): State<AppState>,
    actor: Actor,
    Path(ws): Path<String>,
) -> AppResult<Json<Value>> {
    if ws == "personal" && actor.session.is_some() {
        let _ = migrate_legacy_cloudflare_keys(&st, &actor.name).await;
    }
    st.db
        .with_conn(move |c| store::list(c, &actor, &ws).map(Json))
        .await
}

/// Idempotent, repeatable, reversible migration: move legacy `project_keys(kind='cloudflare')`
/// rows into `personal` workspace `ws_cloud_accounts` without merging distinct tokens,
/// recording full rollback metadata in `cloud_key_migrations`.
pub(in crate::api) async fn migrate_legacy_cloudflare_keys(
    st: &AppState,
    actor_name: &str,
) -> AppResult<usize> {
    let legacy: Vec<(String, String, String, Option<i64>)> = st
        .db
        .with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, label, ciphertext, verified FROM project_keys WHERE kind='cloudflare' ORDER BY updated ASC, id ASC",
            )?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .await?;
    if legacy.is_empty() || !st.vault.is_unlocked().await {
        return Ok(0);
    }
    let group_id: String = st
        .db
        .with_conn(|c| {
            let existing: Option<String> = c
                .query_row(
                    "SELECT id FROM ws_groups WHERE ws='personal' ORDER BY id='default' DESC, id ASC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(g) = existing {
                return Ok(g);
            }
            c.execute(
                "INSERT OR IGNORE INTO ws_spaces(id,name,kind,organization) VALUES('personal','个人工作空间','personal','OpsLink')",
                [],
            )?;
            c.execute(
                "INSERT OR IGNORE INTO ws_groups(ws,id,name,project,environment) VALUES('personal','default','默认主机','OpsLink','production')",
                [],
            )?;
            Ok("default".to_owned())
        })
        .await?;

    let mut migrated = 0usize;
    for (old_id, label, ciphertext, verified) in legacy {
        let aad_old = format!("project-key:cloudflare:{old_id}");
        let Ok(token) = st.vault.decrypt(aad_old.as_bytes(), &ciphertext).await else {
            continue;
        };
        let mut cred = Credential::default();
        cred.token = token.trim().to_owned();
        if cred.check("cloudflare", "", None).is_err() {
            continue;
        }
        let base_name = {
            let trimmed = label.trim();
            if trimmed.is_empty() || check_name(trimmed).is_err() || cred.contains(trimmed) {
                "Cloudflare".to_owned()
            } else {
                trimmed.chars().take(64).collect()
            }
        };
        let gid = group_id.clone();
        let name_candidate = st
            .db
            .with_conn(move |c| {
                let mut candidate = base_name.clone();
                for suffix in 0..=20 {
                    if suffix > 0 {
                        let tag = if suffix == 1 {
                            " (迁移)".to_owned()
                        } else {
                            format!(" (迁移 {suffix})")
                        };
                        let prefix: String = base_name.chars().take(96 - tag.len()).collect();
                        candidate = format!("{prefix}{tag}");
                    }
                    let exists: bool = c.query_row(
                        "SELECT EXISTS(SELECT 1 FROM ws_cloud_accounts WHERE ws='personal' AND group_id=? AND name=?)",
                        params![gid, candidate],
                        |r| r.get(0),
                    )?;
                    if !exists {
                        return Ok(candidate);
                    }
                }
                Ok(format!("Cloudflare-{}", &Uuid::new_v4().simple().to_string()[..8]))
            })
            .await?;

        let account = Account {
            ws: "personal".into(),
            id: Uuid::new_v4().to_string(),
            group_id: group_id.clone(),
            name: name_candidate,
            provider: "cloudflare".into(),
            region: String::new(),
            account_id: String::new(),
            extra: vec![],
            enabled: true,
            version: 1,
            expires: None,
            last_sync: None,
            next_sync: 0,
            status: "unverified".into(),
            last_error: None,
            delegated: false,
            service_id: None,
            interval_secs: 0,
            scheduled_at: None,
            count: 0,
            summary: json!({"migrated_from_project_key": old_id}),
            shared: false,
            source_ws: None,
            shared_allow_write: None,
            shares: Vec::new(),
        };
        let raw = Zeroizing::new(serde_json::to_string(&cred)?);
        let encrypted = st.vault.encrypt(account.aad().as_bytes(), &raw).await?;
        let actor_str = actor_name.to_owned();
        let orig_label = label.clone();
        let orig_cipher = ciphertext.clone();
        let moved = st
            .db
            .with_conn(move |c| {
                let tx = c.unchecked_transaction()?;
                let still_exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM project_keys WHERE id=? AND kind='cloudflare')",
                    [&old_id],
                    |r| r.get(0),
                )?;
                if !still_exists {
                    return Ok(false);
                }
                tx.execute(
                    "INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,account_id,extra,expires,encrypted,summary) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    params![
                        account.ws,
                        account.id,
                        account.group_id,
                        account.name,
                        account.provider,
                        account.region,
                        account.account_id,
                        "[]",
                        account.expires,
                        encrypted,
                        account.summary.to_string(),
                    ],
                )?;
                tx.execute(
                    "INSERT INTO cloud_key_migrations(legacy_id,kind,label,legacy_ciphertext,legacy_verified,target_ws,target_account_id,migrated_at,rolled_back_at) \
                     VALUES(?1,'cloudflare',?2,?3,?4,'personal',?5,unixepoch(),NULL) \
                     ON CONFLICT(legacy_id) DO UPDATE SET \
                     label=excluded.label, legacy_ciphertext=excluded.legacy_ciphertext, legacy_verified=excluded.legacy_verified, \
                     target_ws=excluded.target_ws, target_account_id=excluded.target_account_id, migrated_at=unixepoch(), rolled_back_at=NULL",
                    params![old_id, orig_label, orig_cipher, verified, account.id],
                )?;
                tx.execute(
                    "DELETE FROM project_keys WHERE id=? AND kind='cloudflare'",
                    [&old_id],
                )?;
                let actor = Actor {
                    name: actor_str,
                    session: None,
                    proof: None,
                };
                audit(
                    &tx,
                    &actor,
                    "personal",
                    "cloud.migrate_legacy",
                    &account.id,
                    "success",
                )?;
                tx.commit()?;
                Ok(true)
            })
            .await?;
        if moved {
            migrated += 1;
        }
    }
    Ok(migrated)
}

/// Reversible rollback for legacy Cloudflare credentials migrated via `migrate_legacy_cloudflare_keys`.
/// Restores original `project_keys` rows verbatim and removes migrated `ws_cloud_accounts` entries.
pub(in crate::api) async fn rollback_legacy_cloudflare_migration(
    st: &AppState,
    actor_name: &str,
    legacy_id: Option<&str>,
) -> AppResult<usize> {
    let target_legacy = legacy_id.map(str::to_owned);
    let actor_str = actor_name.to_owned();
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            let mut stmt = tx.prepare(
                "SELECT legacy_id, kind, label, legacy_ciphertext, legacy_verified, target_ws, target_account_id \
                 FROM cloud_key_migrations WHERE rolled_back_at IS NULL AND (?1 IS NULL OR legacy_id=?1) ORDER BY migrated_at DESC",
            )?;
            let rows: Vec<(String, String, String, String, Option<i64>, String, String)> = stmt
                .query_map([&target_legacy], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            drop(stmt);
            let mut rolled_back = 0usize;
            for (lid, kind, label, cipher, verified, tws, tid) in rows {
                tx.execute(
                    "INSERT OR IGNORE INTO project_keys(id,kind,label,ciphertext,verified) VALUES(?1,?2,?3,?4,?5)",
                    params![lid, kind, label, cipher, verified],
                )?;
                tx.execute(
                    "DELETE FROM ws_cloud_accounts WHERE ws=?1 AND id=?2",
                    params![tws, tid],
                )?;
                tx.execute(
                    "UPDATE cloud_key_migrations SET rolled_back_at=unixepoch() WHERE legacy_id=?1",
                    [&lid],
                )?;
                let actor = Actor {
                    name: actor_str.clone(),
                    session: None,
                    proof: None,
                };
                audit(&tx, &actor, &tws, "cloud.migrate_rollback", &tid, "success")?;
                rolled_back += 1;
            }
            tx.commit()?;
            Ok(rolled_back)
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MigrationReq {
    action: String,
    legacy_id: Option<String>,
}

async fn manage_migration(
    State(st): State<AppState>,
    actor: Actor,
    Path(ws): Path<String>,
    body: Result<Json<MigrationReq>, JsonRejection>,
) -> AppResult<Json<Value>> {
    let Json(req) = body.map_err(|_| bad())?;
    if ws != "personal" || actor.session.is_none() {
        return Err(denied());
    }
    let who = actor.clone();
    st.db
        .with_conn(move |c| require(c, &who, "personal", "cloud.manage", None))
        .await?;
    unlocked(&st, &actor).await?;
    match req.action.as_str() {
        "migrate" => {
            let count = migrate_legacy_cloudflare_keys(&st, &actor.name).await?;
            Ok(Json(json!({"action":"migrate","migrated":count})))
        }
        "rollback" => {
            let count =
                rollback_legacy_cloudflare_migration(&st, &actor.name, req.legacy_id.as_deref())
                    .await?;
            Ok(Json(json!({"action":"rollback","rolled_back":count})))
        }
        _ => Err(bad()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestCreds {
    provider: String,
    #[serde(default)]
    account_id: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    token_type: String,
    #[serde(default)]
    extra: Vec<String>,
    credential: Credential,
    expires: Option<i64>,
}

async fn test_credentials(
    State(st): State<AppState>,
    actor: Actor,
    Path(ws): Path<String>,
    body: Result<Json<TestCreds>, JsonRejection>,
) -> AppResult<Json<Value>> {
    let Json(mut req) = body.map_err(|_| bad())?;
    if req.provider == "cloudflare" && req.account_id.is_empty() && !req.region.is_empty() {
        req.account_id = std::mem::take(&mut req.region);
    }
    req.account_id = req.account_id.trim().to_owned();
    req.credential
        .check(&req.provider, &req.region, req.expires)?;
    if req.provider == "cloudflare"
        && !req.account_id.is_empty()
        && (req.account_id.len() != 32 || !req.account_id.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(bad());
    }
    let (who, space) = (actor.clone(), ws.clone());
    st.db
        .with_conn(move |c| require(c, &who, &space, "cloud.manage", None))
        .await?;
    unlocked(&st, &actor).await?;
    if req.provider != "cloudflare" {
        return Err(AppError::BadRequest(
            "Pre-save token test currently supports Cloudflare; save and run Verify & sync for other providers".into(),
        ));
    }
    let client = transport::client()?;
    let mut verifier = transport::LiveCfVerify { client };
    let check_r2 = req.extra.iter().any(|s| s == "r2");
    let res = transport::verify_cloudflare_detailed(
        &req.credential.token,
        &req.account_id,
        &req.token_type,
        check_r2,
        &mut verifier,
    )
    .await?;
    Ok(Json(json!({
        "ok": res.ok,
        "sync_ready": res.sync_ready,
        "provider": "cloudflare",
        "token": res.token,
        "permissions": res.permissions,
        "summary": res.summary,
    })))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    cursor: Option<String>,
}

async fn detail(
    State(st): State<AppState>,
    actor: Actor,
    Path((ws, id)): Path<(String, String)>,
    Query(page): Query<Page>,
) -> AppResult<Json<Value>> {
    st.db
        .with_conn(move |c| store::detail(c, &actor, &ws, &id, page.cursor).map(Json))
        .await
}

async fn create(
    State(st): State<AppState>,
    actor: Actor,
    Path(ws): Path<String>,
    body: Result<Json<Create>, JsonRejection>,
) -> AppResult<Json<Value>> {
    let Json(mut req) = body.map_err(|_| bad())?;
    req.validate()?;
    let account = Account {
        ws,
        id: Uuid::new_v4().to_string(),
        name: req.name,
        group_id: req.group_id,
        provider: req.provider,
        region: req.region,
        account_id: req.account_id,
        extra: req.extra,
        enabled: true,
        version: 1,
        expires: req.expires,
        last_sync: None,
        next_sync: 0,
        status: "unverified".into(),
        last_error: None,
        delegated: false,
        service_id: None,
        interval_secs: 0,
        scheduled_at: None,
        count: 0,
        summary: json!({}),
        shared: false,
        source_ws: None,
        shared_allow_write: None,
        shares: Vec::new(),
    };
    let (who, target) = (actor.clone(), account.clone());
    st.db
        .with_conn(move |c| require(c, &who, &target.ws, "cloud.manage", Some(&target.group_id)))
        .await?;
    unlocked(&st, &actor).await?;
    let raw = Zeroizing::new(serde_json::to_string(&req.credential)?);
    let encrypted = st.vault.encrypt(account.aad().as_bytes(), &raw).await?;
    unlocked(&st, &actor).await?;
    st.db
        .with_conn(move |c| store::create(c, &actor, &account, encrypted).map(Json))
        .await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    action: String,
    version: i64,
    name: Option<String>,
    account_id: Option<String>,
    credential: Option<Credential>,
    service_id: Option<String>,
    interval_secs: Option<i64>,
    expires: Option<i64>,
    target_ws: Option<String>,
    target_group_id: Option<String>,
    allow_write: Option<bool>,
}
async fn update(
    State(st): State<AppState>,
    actor: Actor,
    Path((ws, id)): Path<(String, String)>,
    body: Result<Json<Change>, JsonRejection>,
) -> AppResult<Json<Value>> {
    let Json(mut change) = body.map_err(|_| bad())?;
    if !matches!(
        change.action.as_str(),
        "sync"
            | "test"
            | "grant"
            | "revoke"
            | "disable"
            | "enable"
            | "remove"
            | "rename"
            | "rotate"
            | "share"
            | "unshare"
    ) || change.name.is_some() != (change.action == "rename")
        || change.credential.is_some() != (change.action == "rotate")
        || (change.account_id.is_some() && change.action != "rotate")
        || (change.expires.is_some() && change.action != "rotate")
        || change.service_id.is_some() != change.interval_secs.is_some()
        || change
            .interval_secs
            .is_some_and(|i| change.action != "grant" || !(300..=86400).contains(&i))
        || (change.action == "share"
            && (change.target_ws.as_deref().unwrap_or("").is_empty()
                || change.target_group_id.as_deref().unwrap_or("").is_empty()))
        || (change.action == "unshare" && change.target_ws.as_deref().unwrap_or("").is_empty())
        || (!matches!(change.action.as_str(), "share" | "unshare")
            && (change.target_ws.is_some()
                || change.target_group_id.is_some()
                || change.allow_write.is_some()))
    {
        return Err(bad());
    }
    let delegated = change.action == "sync" && actor.session.is_none();
    if !delegated && actor.session.is_none() {
        return Err(denied());
    }
    let permission = if delegated {
        "cloud.sync"
    } else {
        "cloud.manage"
    };
    let (who, ver) = (actor.clone(), change.version);
    let needs_cipher = matches!(change.action.as_str(), "grant" | "sync" | "test" | "rename");
    let (account, cipher) = st
        .db
        .with_conn(move |c| {
            require(c, &who, &ws, permission, None)?;
            let account = store::load(c, &ws, &id)?;
            require(c, &who, &ws, permission, Some(&account.group_id))?;
            if delegated {
                store::can_sync(c, &who, &account)?
            } else {
                store::manage(c, &who, &account)?
            }
            if ver != account.version {
                return Err(conflict());
            }
            let credential: Option<String> = if delegated {
                c.query_row(
                    "SELECT delegated FROM ws_cloud_accounts WHERE ws=? AND id=?",
                    params![ws, id],
                    |r| r.get(0),
                )?
            } else if needs_cipher {
                Some(c.query_row(
                    "SELECT encrypted FROM ws_cloud_accounts WHERE ws=? AND id=?",
                    params![ws, id],
                    |r| r.get(0),
                )?)
            } else {
                None
            };
            Ok((account, credential))
        })
        .await?;
    if !delegated {
        unlocked(&st, &actor).await?
    }
    let mut sealed = None;
    match change.action.as_str() {
        "sync" | "test" | "grant" => {
            account.live()?;
            let cipher = cipher.ok_or(AppError::VaultLocked)?;
            let plain = if delegated {
                account
                    .service(&st)
                    .await?
                    .decrypt(account.aad().as_bytes(), &cipher)
                    .await
                    .map_err(|_| AppError::VaultLocked)?
            } else {
                st.vault.decrypt(account.aad().as_bytes(), &cipher).await?
            };
            if change.action == "sync" {
                let credential: Credential =
                    serde_json::from_str(&plain).map_err(|_| AppError::VaultLocked)?;
                credential.check(&account.provider, &account.region, account.expires)?;
                return sync(st, actor, account, credential).await.map(Json);
            }
            if change.action == "test" {
                let credential: Credential =
                    serde_json::from_str(&plain).map_err(|_| AppError::VaultLocked)?;
                credential.check(&account.provider, &account.region, account.expires)?;
                if account.provider == "cloudflare" {
                    let client = transport::client()?;
                    let mut verifier = transport::LiveCfVerify { client };
                    let check_r2 = account.extra.iter().any(|s| s == "r2");
                    let res = transport::verify_cloudflare_detailed(
                        &credential.token,
                        &account.account_id,
                        "",
                        check_r2,
                        &mut verifier,
                    )
                    .await?;
                    return Ok(Json(json!({
                        "ok": res.ok,
                        "sync_ready": res.sync_ready,
                        "provider": "cloudflare",
                        "token": res.token,
                        "permissions": res.permissions,
                        "summary": res.summary,
                    })));
                }
                return sync(st, actor, account, credential).await.map(Json);
            }
            let mut target = account.clone();
            target.service_id = change.service_id.clone();
            target.interval_secs = change.interval_secs.unwrap_or_default();
            sealed = Some(
                target
                    .service(&st)
                    .await?
                    .encrypt(account.aad().as_bytes(), &plain)
                    .await?,
            );
        }
        "rotate" => {
            let mut target = account.clone();
            if let Some(ref raw_aid) = change.account_id {
                let trimmed = raw_aid.trim().to_owned();
                if target.provider != "cloudflare"
                    || (!trimmed.is_empty()
                        && (trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())))
                    || (trimmed.is_empty() && target.extra.iter().any(|s| s == "r2"))
                {
                    return Err(bad());
                }
                target.account_id = trimmed.clone();
                change.account_id = Some(trimmed);
            }
            // Omitting the expiry when rotating must not silently extend a time-limited grant.
            change.expires = change.expires.or(account.expires);
            target.expires = change.expires;
            let credential = change.credential.as_ref().ok_or_else(bad)?;
            credential.check(&target.provider, &target.region, target.expires)?;
            if credential.contains(&target.name)
                || credential.contains(&target.region)
                || credential.contains(&target.account_id)
            {
                return Err(bad());
            }
            let raw = Zeroizing::new(serde_json::to_string(&credential)?);
            sealed = Some(st.vault.encrypt(target.aad().as_bytes(), &raw).await?);
        }
        "rename" => {
            let name = change.name.as_deref().ok_or_else(bad)?;
            check_name(name)?;
            let cipher = cipher.ok_or(AppError::VaultLocked)?;
            let plain = st.vault.decrypt(account.aad().as_bytes(), &cipher).await?;
            let credential: Credential =
                serde_json::from_str(&plain).map_err(|_| AppError::VaultLocked)?;
            if credential.contains(name) {
                return Err(bad());
            }
        }
        _ => {}
    }
    unlocked(&st, &actor).await?;
    st.db
        .with_conn(move |c| store::modify(c, &actor, &account, change, sealed).map(Json))
        .await
}

async fn sync(
    st: AppState,
    actor: Actor,
    account: Account,
    credentials: Credential,
) -> AppResult<Value> {
    let client = transport::client()?;
    let slot = SYNC.try_acquire().map_err(|_| busy())?;
    let lease = Uuid::new_v4().to_string();
    let (a, b, l) = (actor.clone(), account.clone(), lease.clone());
    st.db
        .with_conn(move |c| store::begin(c, &a, &b, &l))
        .await?;
    // Finish store reconciliation on client disconnect. A crashed process leaves a bounded lease.
    tokio::spawn(async move {
        let _slot = slot;
        let started = std::time::Instant::now();
        let mut rpc = transport::Live {
            st: &st,
            actor: &actor,
            account: &account,
            credentials: &credentials,
            lease: &lease,
            calls: 0,
            client,
        };
        let result = tokio::time::timeout(
            Duration::from_secs(65),
            providers::collect(&account, &mut rpc),
        )
        .await
        .unwrap_or_else(|_| Err(upstream()));
        let result = match result {
            Ok(inv) => rpc
                .check()
                .await
                .and_then(|_| inv.reject_echo(&credentials))
                .map(|_| inv),
            Err(e) => Err(e),
        };
        st.db
            .with_conn(move |c| store::finish(c, &actor, &account, &lease, result, started))
            .await
    })
    .await
    .map_err(|_| upstream())?
}
