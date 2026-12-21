//! Cloud inventory and approval-bound provider operations. A sync is published in one transaction only after every page succeeds.
pub(in crate::api) mod client;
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
    routing::get,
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
pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/{id}/cloud", get(list).post(create))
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
fn providers() -> Value {
    json!([
     {"provider":"cloudflare","label":"Cloudflare","fields":["token"],"capabilities":["zones","dns"],"optional":["r2"]},
     {"provider":"netcup","label":"Netcup CCP / SCP","fields":["customer","key","secret"],"capabilities":["dns","scp_instances"],"optional":[]},
     {"provider":"aliyun","label":"Alibaba Cloud ECS","fields":["key","secret","token?"],"capabilities":["instances","attached_networks"],"optional":["disks","quota"]},
     {"provider":"tencent","label":"Tencent Cloud CVM","fields":["key","secret","token?"],"capabilities":["instances","attached_networks"],"optional":["disks","balance","billing","budgets"]}
    ])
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
    fn check(&self, provider: &str, expires: Option<i64>) -> AppResult<()> {
        let valid =
            |s: &str| (8..=4096).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic());
        if expires.is_some_and(|ts| ts <= Utc::now().timestamp() || ts > 253402300799) {
            return Err(bad());
        }
        let good = match provider {
            "cloudflare" | "netcup" if provider == "cloudflare" || !self.token.is_empty() => {
                (provider != "netcup" || expires.is_some())
                    && valid(&self.token)
                    && self.key.is_empty()
                    && self.secret.is_empty()
                    && self.customer.is_empty()
            }
            "netcup" => {
                valid(&self.key)
                    && valid(&self.secret)
                    && self.token.is_empty()
                    && (1..=20).contains(&self.customer.len())
                    && self.customer.bytes().all(|b| b.is_ascii_digit())
            }
            "aliyun" | "tencent" => {
                valid(&self.key)
                    && self.key.len() <= 128
                    && self.key.bytes().all(|b| b.is_ascii_alphanumeric())
                    && valid(&self.secret)
                    && self.customer.is_empty()
                    && (self.token.is_empty() || (valid(&self.token) && expires.is_some()))
            }
            _ => false,
        };
        if good { Ok(()) } else { Err(bad()) }
    }
    fn matches_region(&self, provider: &str, region: &str) -> AppResult<()> {
        if provider == "netcup" && ((region == "scp") != !self.token.is_empty()) {
            return Err(bad());
        }
        Ok(())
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
        if self.credential.contains(&self.name) || self.credential.contains(&self.region) {
            return Err(bad());
        }
        self.credential.check(&self.provider, self.expires)?;
        self.credential
            .matches_region(&self.provider, &self.region)?;
        self.extra.sort();
        self.extra.dedup();
        let r = &self.region;
        let label = |p: &str| {
            !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        let valid = match self.provider.as_str() {
            "cloudflare" => {
                self.extra.iter().all(|s| s == "r2")
                    && ((r.is_empty() && self.extra.is_empty())
                        || (r.len() == 32 && r.bytes().all(|b| b.is_ascii_hexdigit())))
            }
            "netcup" => {
                self.extra.is_empty()
                    && (r == "scp"
                        || (r.len() <= 253 && r.contains('.') && r.split('.').all(label)))
            }
            "aliyun" | "tencent" => {
                r.len() <= 40
                    && r.contains('-')
                    && label(r)
                    && self.extra.iter().all(|s| {
                        s == "disks"
                            || if self.provider == "aliyun" {
                                s == "quota"
                            } else {
                                matches!(s.as_str(), "balance" | "billing" | "budgets")
                            }
                    })
            }
            _ => false,
        };
        if !valid {
            return Err(bad());
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize, Clone)]
struct Account {
    ws: String,
    id: String,
    group_id: String,
    name: String,
    provider: String,
    region: String,
    extra: Vec<String>,
    enabled: bool,
    version: i64,
    expires: Option<i64>,
    last_sync: Option<i64>,
    next_sync: i64,
    status: String,
    delegated: bool,
    service_id: Option<String>,
    interval_secs: i64,
    scheduled_at: Option<i64>,
    count: i64,
    summary: Value,
}
impl Account {
    fn aad(&self) -> String {
        json!([
            "opslink-cloud-v1",
            self.ws,
            self.id,
            self.group_id,
            self.provider,
            self.region,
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
    st.db
        .with_conn(move |c| store::list(c, &actor, &ws).map(Json))
        .await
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
        extra: req.extra,
        enabled: true,
        version: 1,
        expires: req.expires,
        last_sync: None,
        next_sync: 0,
        status: "unverified".into(),
        delegated: false,
        service_id: None,
        interval_secs: 0,
        scheduled_at: None,
        count: 0,
        summary: json!({}),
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
    credential: Option<Credential>,
    service_id: Option<String>,
    interval_secs: Option<i64>,
    expires: Option<i64>,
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
        "sync" | "grant" | "revoke" | "disable" | "enable" | "remove" | "rename" | "rotate"
    ) || change.name.is_some() != (change.action == "rename")
        || change.credential.is_some() != (change.action == "rotate")
        || (change.expires.is_some() && change.action != "rotate")
        || change.service_id.is_some() != change.interval_secs.is_some()
        || change
            .interval_secs
            .is_some_and(|i| change.action != "grant" || !(300..=86400).contains(&i))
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
    let needs_cipher = matches!(change.action.as_str(), "grant" | "sync" | "rename");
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
        "sync" | "grant" => {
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
                credential.check(&account.provider, account.expires)?;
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
            // Omitting the expiry when rotating must not silently extend a time-limited grant.
            change.expires = change.expires.or(account.expires);
            target.expires = change.expires;
            let credential = change.credential.as_ref().ok_or_else(bad)?;
            credential.check(&target.provider, target.expires)?;
            credential.matches_region(&target.provider, &target.region)?;
            if credential.contains(&target.name) || credential.contains(&target.region) {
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
