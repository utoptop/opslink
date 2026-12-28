//! Admin-only repository inventory. This cache is never an authorization
//! source. Fetch into memory first, then publish a complete snapshot atomically.
use super::workspaces::integrations::require_github_owner;
use super::{
    client_api::github::{api_base, http_client, require_active_account},
    control::verify_session,
    projects::credential,
};
use crate::{
    ai::redactor::redact_sensitive,
    error::{AppError, AppResult},
    security::auth::UnlockedAuth,
    state::AppState,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
};
use reqwest::header::{ETAG, IF_NONE_MATCH, LINK};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::HashSet, time::Duration};
use uuid::Uuid;

const PER_PAGE: usize = 100;
const PAGE_LIMIT: usize = 500;
const PAGE_BYTES: usize = 4 * 1024 * 1024;
static FETCHES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/github/accounts/{id}/repositories", get(list))
        .route(
            "/github/accounts/{id}/repositories/sync",
            post(refresh).put(schedule),
        )
}

fn stale() -> AppError {
    AppError::Conflict("GitHub sync in progress or authorization changed".into())
}
fn invalid() -> AppError {
    AppError::Upstream("Incomplete or inconsistent GitHub repository inventory".into())
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct QueryParams {
    page: Option<usize>,
    per_page: Option<usize>,
    q: String,
    owner: String,
    visibility: String,
    sort: String,
}

async fn list(
    State(st): State<AppState>,
    Path(id): Path<String>,
    auth: UnlockedAuth,
    Query(q): Query<QueryParams>,
) -> AppResult<Json<Value>> {
    let page = q.page.unwrap_or(1);
    let limit = q.per_page.unwrap_or(30);
    let bad = || AppError::BadRequest("Invalid repository filter".into());
    if !(1..=100).contains(&limit)
        || !(1..=PAGE_LIMIT * PER_PAGE).contains(&page)
        || q.owner.len() > 100
        || q.q.len() > 128
    {
        return Err(bad());
    }
    let order = match q.sort.as_str() {
        "" | "updated" => "updated_at DESC",
        "pushed" => "pushed_at DESC",
        "full_name" => "full_name ASC",
        _ => return Err(bad()),
    };
    let visibility = match q.visibility.as_str() {
        "" | "all" => None,
        "private" => Some(true),
        "public" => Some(false),
        _ => return Err(bad()),
    };
    st.db
        .with_conn(move |c| {
            verify_session(c, &auth)?;
            require_github_owner(c,&id,&auth.session.identity.username)?;
            require_active_account(c, &id)?;
            let (synced, automatic, syncing, error) = c
                .query_row(
                    "SELECT synced_at,automatic,coalesce(lease_until>unixepoch(),0),error
             FROM github_repo_sync WHERE account_id=?",
                    [&id],
                    |r| Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, bool>(1)?, r.get::<_, bool>(2)?, r.get::<_, Option<String>>(3)?)),
                )
                .optional()?
                .unwrap_or_default();
            let filter = "FROM github_repo_cache WHERE account_id=?1
            AND (?2='' OR substr(full_name,1,instr(full_name,'/')-1)=?2 COLLATE NOCASE)
            AND (?3 IS NULL OR private=?3)
            AND (?4='' OR instr(lower(full_name||' '||coalesce(json_extract(summary,'$.description'),'')||' '||
                 coalesce(json_extract(summary,'$.language'),'')),lower(?4))>0)";
            let search = q.q.trim();
            let mut items = Vec::new();
            let mut total = 0i64;
            // A provider rejection blocks access even to the old snapshot. A
            // transient network failure keeps the last successful inventory.
            if synced.is_some() && error.as_deref() != Some("authorization_denied") {
                total = c.query_row(&format!("SELECT count(*) {filter}"), params![id, q.owner, visibility, search], |r| r.get(0))?;
                let mut stmt = c.prepare(&format!("SELECT summary {filter} ORDER BY {order},repo_id LIMIT ?5 OFFSET ?6"))?;
                for raw in stmt.query_map(params![id, q.owner, visibility, search, limit, (page - 1) * limit], |r| r.get::<_, String>(0))? {
                    items.push(serde_json::from_str::<Value>(&raw?)?);
                }
            }
            Ok(Json(json!({"repositories":items,"total":total,"has_more":(page*limit) < total as usize,
            "synced_at":synced,"automatic":automatic,"syncing":syncing,"error":error,"untrusted":true})))
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Schedule {
    automatic: bool,
}

fn audit(c: &Connection, id: &str, actor: &str, kind: &str, result: &str) -> AppResult<()> {
    c.execute(
        "INSERT INTO jobs(kind,target,actor,finished,status) VALUES(?,?,?,unixepoch(),?)",
        params![kind, id, actor, result],
    )?;
    crate::api::client_api::github::operations::audit(
        c,
        id,
        actor,
        kind,
        id,
        result,
        &Uuid::new_v4().to_string(),
        json!({}),
    )
}

fn ensure(c: &Connection, id: &str) -> AppResult<()> {
    require_active_account(c, id)?;
    c.execute(
        "INSERT OR IGNORE INTO github_repo_sync(account_id,account_version)
        SELECT id,version FROM project_keys WHERE id=? AND kind='github'",
        [id],
    )?;
    Ok(())
}

async fn schedule(
    State(st): State<AppState>,
    Path(id): Path<String>,
    auth: UnlockedAuth,
    Json(input): Json<Schedule>,
) -> AppResult<Json<Value>> {
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            verify_session(&tx, &auth)?;
            require_github_owner(&tx,&id,&auth.session.identity.username)?;
            ensure(&tx, &id)?;
            tx.execute(
                "UPDATE github_repo_sync SET automatic=?1,next_sync=unixepoch(),lease=NULL,lease_until=NULL
            WHERE account_id=?2 AND automatic<>?1",
                params![input.automatic, id],
            )?;
            audit(&tx, &id, &auth.session.identity.username, if input.automatic { "github.sync.enable" } else { "github.sync.disable" }, "success")?;
            tx.commit()?;
            Ok(Json(json!({"ok":true})))
        })
        .await
}

#[derive(Serialize, Deserialize)]
struct Tag {
    etag: Option<String>,
    count: usize,
    more: bool,
}

#[derive(Clone)]
struct Lease {
    account: String,
    version: i64,
    generation: String,
    auth: Option<UnlockedAuth>,
}
impl Lease {
    fn check(&self, c: &Connection) -> AppResult<()> {
        if let Some(auth) = &self.auth {
            verify_session(c, auth)?;
            require_github_owner(c, &self.account, &auth.session.identity.username)?;
        }
        require_active_account(c, &self.account)?;
        if !c
            .prepare(
                "SELECT 1 FROM github_repo_sync s JOIN project_keys k ON k.id=s.account_id
            WHERE s.account_id=? AND k.version=? AND s.account_version=k.version
            AND s.lease=? AND s.lease_until>unixepoch() AND (s.automatic=1 OR ?)",
            )?
            .exists(params![
                self.account,
                self.version,
                self.generation,
                self.auth.is_some()
            ])?
        {
            return Err(stale());
        }
        Ok(())
    }

    fn actor(&self) -> &str {
        self.auth
            .as_ref()
            .map(|a| a.session.identity.username.as_str())
            .unwrap_or("github-sync")
    }
}

fn claim(
    c: &Connection,
    account: String,
    auth: Option<UnlockedAuth>,
) -> AppResult<(Lease, Vec<Tag>)> {
    let tx = c.unchecked_transaction()?;
    if let Some(user) = &auth {
        verify_session(&tx, user)?;
        require_github_owner(&tx, &account, &user.session.identity.username)?;
        ensure(&tx, &account)?;
    }
    let generation = Uuid::new_v4().to_string();
    let (version, tags) = tx
        .query_row(
            "UPDATE github_repo_sync SET lease=?,lease_until=unixepoch()+180
        WHERE account_id=? AND coalesce(lease_until,0)<=unixepoch()
         AND (? OR (automatic=1 AND next_sync<=unixepoch()))
         RETURNING account_version,pages",
            params![generation, account, auth.is_some()],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?
        .ok_or_else(stale)?;
    let job = Lease {
        account,
        version,
        generation,
        auth,
    };
    job.check(&tx)?;
    let tags = serde_json::from_str(&tags)?;
    tx.commit()?;
    Ok((job, tags))
}

// No URL templates, clone credentials, action payloads or free-form HTML.
#[derive(Serialize, Deserialize)]
struct Repo {
    id: i64,
    full_name: String,
    name: String,
    private: bool,
    default_branch: Option<String>,
    description: Option<String>,
    language: Option<String>,
    updated_at: Option<String>,
    pushed_at: Option<String>,
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    disabled: bool,
    stargazers_count: Option<i64>,
    forks_count: Option<i64>,
    open_issues_count: Option<i64>,
}
impl Repo {
    fn clean(&mut self, secret: &str) -> AppResult<()> {
        let (owner, name) = self.full_name.split_once('/').ok_or_else(invalid)?;
        if self.id <= 0
            || owner.is_empty()
            || name.is_empty()
            || name != self.name
            || self.full_name.len() > 160
            || ![owner, name].iter().all(|s| {
                s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
            })
            || self.full_name.contains(secret)
            || redact_sensitive(&self.full_name) != self.full_name
        {
            return Err(invalid());
        }
        for (field, limit) in [
            (&mut self.description, 512),
            (&mut self.language, 64),
            (&mut self.default_branch, 255),
            (&mut self.updated_at, 48),
            (&mut self.pushed_at, 48),
        ] {
            if let Some(value) = field {
                if value.len() > 4096 {
                    return Err(invalid());
                }
                *value = redact_sensitive(&value.replace(secret, "[REDACTED]"))
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(limit)
                    .collect();
            }
        }
        Ok(())
    }
}
#[derive(Deserialize)]
struct InstallationPage {
    total_count: usize,
    repositories: Vec<Repo>,
}

#[derive(Default)]
struct Snapshot {
    seen: HashSet<i64>,
    names: HashSet<String>,
    changed: Vec<(usize, Repo)>,
    tags: Vec<Tag>,
}
impl Snapshot {
    fn mark(&mut self, id: i64, name: &str) -> AppResult<()> {
        if !self.seen.insert(id) || !self.names.insert(name.to_ascii_lowercase()) {
            return Err(invalid());
        }
        Ok(())
    }
}

fn response_error(status: StatusCode, remaining: Option<&str>) -> AppError {
    let (status, code, message) = match status.as_u16() {
        429 => (
            StatusCode::TOO_MANY_REQUESTS,
            "GITHUB_RATE_LIMIT",
            "GitHub API rate limit reached",
        ),
        403 if remaining == Some("0") => (
            StatusCode::TOO_MANY_REQUESTS,
            "GITHUB_RATE_LIMIT",
            "GitHub API rate limit reached",
        ),
        401 | 403 | 404 => (
            StatusCode::FORBIDDEN,
            "GITHUB_SYNC_DENIED",
            "GitHub denied access to this repository inventory",
        ),
        _ => (
            StatusCode::BAD_GATEWAY,
            "GITHUB_SYNC_UNAVAILABLE",
            "GitHub repository sync unavailable",
        ),
    };
    AppError::Structured {
        status,
        code: code.into(),
        message: message.into(),
        details: Value::Null,
    }
}

async fn guard(st: &AppState, job: &Lease) -> AppResult<()> {
    if !st.vault.is_unlocked().await {
        return Err(AppError::VaultLocked);
    }
    if let Some(auth) = &job.auth
        && !auth.session.identity.unlocked(st).await
    {
        return Err(AppError::VaultLocked);
    }
    let active = job.clone();
    st.db.with_conn(move |c| active.check(c)).await
}

async fn cached_page(st: &AppState, job: &Lease, page: usize) -> AppResult<Vec<(i64, String)>> {
    let job = job.clone();
    st.db
        .with_conn(move |c| {
            job.check(c)?;
            let mut q = c.prepare(
                "SELECT repo_id,full_name FROM github_repo_cache WHERE account_id=? AND page=?",
            )?;
            Ok(
                q.query_map(params![job.account, page], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?,
            )
        })
        .await
}

async fn fetch(st: &AppState, job: &Lease, previous: Vec<Tag>) -> AppResult<Snapshot> {
    guard(st, job).await?;
    let key = credential(st, &job.account, Some("github")).await?;
    if key.version != job.version {
        return Err(stale());
    }
    let app = job.account.starts_with("app-");
    let url = format!(
        "{}{}",
        api_base(),
        if app {
            "/installation/repositories"
        } else {
            "/user/repos"
        }
    );
    let client = http_client()?;
    let mut result = Snapshot::default();
    let mut expected = None;
    let unavailable = || response_error(StatusCode::BAD_GATEWAY, None);
    for page in 1..=PAGE_LIMIT {
        guard(st, job).await?;
        let mut request = client
            .get(&url)
            .bearer_auth(key.token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .query(&[("page", page), ("per_page", PER_PAGE)]);
        if !app {
            request = request.query(&[("sort", "full_name"), ("direction", "asc")]);
        }
        let prior = previous.get(page - 1);
        if let Some(etag) = prior.and_then(|p| p.etag.as_ref()) {
            request = request.header(IF_NONE_MATCH, etag);
        }
        let mut response = request.send().await.map_err(|_| unavailable())?;
        // Link URLs are never followed. Only use the relation to decide
        // whether to increment the page on our original fixed endpoint.
        let next = response
            .headers()
            .get_all(LINK)
            .iter()
            .any(|v| v.to_str().is_ok_and(|s| s.contains("rel=\"next\"")));
        if response.status() == StatusCode::NOT_MODIFIED {
            let old = prior.filter(|p| p.etag.is_some()).ok_or_else(invalid)?;
            let rows = cached_page(st, job, page).await?;
            if rows.len() != old.count {
                return Err(invalid());
            }
            for (id, name) in rows {
                result.mark(id, &name)?;
            }
            let more = next || old.more || old.count == PER_PAGE;
            result.tags.push(Tag {
                etag: old.etag.clone(),
                count: old.count,
                more,
            });
            if !more {
                return complete(result, expected);
            }
            continue;
        }
        if response.status() != StatusCode::OK {
            return Err(response_error(
                response.status(),
                response
                    .headers()
                    .get("X-RateLimit-Remaining")
                    .and_then(|s| s.to_str().ok()),
            ));
        }
        let etag = response
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .filter(|v| {
                v.len() <= 160 && !v.contains(key.token.as_str()) && redact_sensitive(v) == *v
            })
            .map(str::to_owned);
        let mut body = Vec::new();
        while let Some(bytes) = response.chunk().await.map_err(|_| unavailable())? {
            if body.len() + bytes.len() > PAGE_BYTES {
                return Err(invalid());
            }
            body.extend_from_slice(&bytes);
        }
        let repos: Vec<Repo> = if app {
            let data: InstallationPage = serde_json::from_slice(&body).map_err(|_| invalid())?;
            if expected.is_some_and(|n| n != data.total_count) {
                return Err(invalid());
            }
            expected = Some(data.total_count);
            data.repositories
        } else {
            serde_json::from_slice(&body).map_err(|_| invalid())?
        };
        let count = repos.len();
        if count > PER_PAGE || (next && count == 0) {
            return Err(invalid());
        }
        for mut repo in repos {
            repo.clean(&key.token)?;
            result.mark(repo.id, &repo.full_name)?;
            result.changed.push((page, repo));
        }
        let more = next || count == PER_PAGE || expected.is_some_and(|n| result.seen.len() < n);
        if more && count == 0 {
            return Err(invalid());
        }
        result.tags.push(Tag { etag, count, more });
        if !more {
            return complete(result, expected);
        }
    }
    Err(invalid())
}

fn complete(result: Snapshot, expected: Option<usize>) -> AppResult<Snapshot> {
    if expected.is_some_and(|n| result.seen.len() != n) {
        return Err(invalid());
    }
    Ok(result)
}

// Delete missing rows only after a complete traversal. Even a failure on
// the last page leaves the old cache and its ETags entirely untouched.
fn publish(c: &Connection, job: &Lease, inventory: Snapshot) -> AppResult<()> {
    let tx = c.unchecked_transaction()?;
    job.check(&tx)?;
    let old = tx
        .prepare("SELECT repo_id FROM github_repo_cache WHERE account_id=?")?
        .query_map([&job.account], |r| r.get::<_, i64>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    {
        let mut remove =
            tx.prepare("DELETE FROM github_repo_cache WHERE account_id=? AND repo_id=?")?;
        for id in old {
            if !inventory.seen.contains(&id) {
                remove.execute(params![job.account, id])?;
            }
        }
        let mut upsert = tx.prepare(
            "INSERT INTO github_repo_cache(account_id,repo_id,page,full_name,private,updated_at,pushed_at,summary)
             VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(account_id,repo_id) DO UPDATE SET
             page=excluded.page,full_name=excluded.full_name,private=excluded.private,
             updated_at=excluded.updated_at,pushed_at=excluded.pushed_at,summary=excluded.summary
             WHERE page<>excluded.page OR summary<>excluded.summary",
        )?;
        for (page, repo) in inventory.changed {
            upsert.execute(params![
                job.account,
                repo.id,
                page,
                repo.full_name,
                repo.private,
                repo.updated_at,
                repo.pushed_at,
                serde_json::to_string(&repo)?
            ])?;
        }
    }
    tx.execute(
        "UPDATE github_repo_sync SET synced_at=unixepoch(),pages=?,lease=NULL,
        lease_until=NULL,error=NULL,next_sync=unixepoch()+3600 WHERE account_id=? AND lease=?",
        params![
            serde_json::to_string(&inventory.tags)?,
            job.account,
            job.generation
        ],
    )?;
    audit(&tx, &job.account, job.actor(), "github.sync", "success")?;
    tx.commit()?;
    Ok(())
}

async fn synchronize(st: &AppState, id: String, auth: Option<UnlockedAuth>) -> AppResult<()> {
    let _permit = FETCHES.try_acquire().map_err(|_| stale())?;
    let (job, tags) = st.db.with_conn(move |c| claim(c, id, auth)).await?;
    let result = async {
        let inventory = tokio::time::timeout(Duration::from_secs(120), fetch(st, &job, tags))
            .await
            .map_err(|_| response_error(StatusCode::GATEWAY_TIMEOUT, None))??;
        guard(st, &job).await?;
        let current = job.clone();
        st.db
            .with_conn(move |c| publish(c, &current, inventory))
            .await
    }
    .await;
    if let Err(e) = &result {
        let code = match e.code() {
            "GITHUB_SYNC_DENIED" => "authorization_denied",
            "GITHUB_RATE_LIMIT" => "rate_limit",
            "VAULT_LOCKED" => "locked",
            _ => "sync_failed",
        };
        st.db
            .with_conn(move |c| {
                let tx = c.unchecked_transaction()?;
                if tx.execute(
                    "UPDATE github_repo_sync SET lease=NULL,lease_until=NULL,next_sync=unixepoch()+3600,
                error=CASE WHEN error='authorization_denied' THEN error ELSE ? END
                WHERE account_id=? AND lease=?",
                    params![code, job.account, job.generation],
                )? == 1
                {
                    audit(&tx, &job.account, job.actor(), "github.sync", "failed")?;
                }
                tx.commit()?;
                Ok(())
            })
            .await?;
    }
    result
}

async fn refresh(
    State(st): State<AppState>,
    Path(id): Path<String>,
    auth: UnlockedAuth,
) -> AppResult<Json<Value>> {
    synchronize(&st, id, Some(auth)).await?;
    Ok(Json(json!({"ok":true})))
}

async fn scheduled(st: &AppState) -> AppResult<()> {
    if !st.vault.is_unlocked().await {
        return Ok(());
    }
    let ids = st
        .db
        .with_conn(|c| {
            let mut q = c.prepare(
                "SELECT s.account_id FROM github_repo_sync s
            LEFT JOIN github_account_meta m ON s.account_id=m.account_id
            WHERE s.automatic=1 AND s.next_sync<=unixepoch() AND coalesce(s.lease_until,0)<=unixepoch()
            AND m.disabled_at IS NULL AND (m.expires_at IS NULL OR m.expires_at>unixepoch())
            ORDER BY s.next_sync LIMIT 4",
            )?;
            Ok(q.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?)
        })
        .await?;
    for id in ids {
        if !st.vault.is_unlocked().await {
            break;
        }
        if let Err(e) = synchronize(st, id, None).await {
            tracing::warn!(
                code = e.code(),
                "Scheduled GitHub inventory synchronization deferred"
            );
        }
    }
    Ok(())
}

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        loop {
            if let Err(e) = scheduled(&st).await {
                tracing::warn!(code = e.code(), "GitHub inventory schedule unavailable");
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        api::client_api::github::lock_test_github_api_base,
        config::Config,
        db::Database,
        security::{
            auth::{AuthSession, SESSION_COOKIE_NAME, hash_session_token},
            identity::{Credentials, lookup},
        },
    };
    use axum::{http::HeaderMap, response::IntoResponse};
    use axum_extra::extract::cookie::CookieJar;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    };

    const TOKEN: &str = "fixture-github-credential-must-not-be-stored";

    async fn fixture() -> AppResult<(tempfile::TempDir, AppState, UnlockedAuth)> {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.path().to_owned();
        let st = AppState::new(cfg, Database::open_in_memory()?);
        let (jar, _) = crate::api::auth::setup(
            State(st.clone()),
            CookieJar::new(),
            Json(Credentials {
                username: "owner321".into(),
                password: "test-password-12345".into(),
                ..Default::default()
            }),
        )
        .await?;
        let token_hash = hash_session_token(jar.get(SESSION_COOKIE_NAME).unwrap().value());
        let identity = lookup(&st, token_hash.clone()).await?;
        let cipher = st.vault.encrypt(b"project-key:github:pat", TOKEN).await?;
        st.db
            .with_conn(move |c| {
                c.execute("INSERT INTO project_keys(id,kind,label,ciphertext) VALUES ('pat','github','test',?)", [cipher])?;
                c.execute("INSERT INTO jobs(kind,target,actor,status) VALUES('github.account.create','pat','owner321','success')",[])?;
                Ok(())
            })
            .await?;
        Ok((
            dir,
            st,
            UnlockedAuth {
                session: AuthSession {
                    identity,
                    token_hash,
                },
            },
        ))
    }

    #[derive(Deserialize)]
    struct GithubPage {
        page: usize,
        per_page: usize,
    }

    async fn mock(
        State(mode): State<Arc<AtomicUsize>>,
        Query(p): Query<GithubPage>,
        headers: HeaderMap,
    ) -> axum::response::Response {
        if p.per_page != 100
            || headers.get("authorization").and_then(|v| v.to_str().ok())
                != Some(&format!("Bearer {TOKEN}"))
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let mode = mode.load(SeqCst);
        if mode == 3 {
            return StatusCode::FORBIDDEN.into_response();
        }
        if mode != 0 {
            let expected = if p.page == 1 {
                "\"first\""
            } else {
                "\"second\""
            };
            if headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) != Some(expected) {
                return StatusCode::PRECONDITION_FAILED.into_response();
            }
            if p.page == 1 {
                return StatusCode::NOT_MODIFIED.into_response();
            }
            if mode == 1 {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            return Json(json!([])).into_response();
        }
        let name = if p.page == 1 { "blue" } else { "green" };
        let repo = json!({
            "id":p.page,"name":name,"full_name":format!("team/{name}"),"private":p.page==1,
            "language":"Rust","default_branch":"main","description":format!("test {TOKEN}"),
            "homepage":TOKEN,"clone_url":TOKEN,
        });
        if p.page == 1 {
            (
                [
                    (ETAG, "\"first\""),
                    (LINK, "<https://untrusted.invalid/page>; rel=\"next\""),
                ],
                Json(json!([repo])),
            )
                .into_response()
        } else {
            ([(ETAG, "\"second\"")], Json(json!([repo]))).into_response()
        }
    }

    #[tokio::test]
    async fn github_sync_traverses_pages_reuses_etags_and_only_prunes_on_complete_success()
    -> AppResult<()> {
        let (_dir, st, auth) = fixture().await?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let _guard = lock_test_github_api_base(base).await;
        let mode = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route("/user/repos", get(mock))
            .with_state(mode.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let sync = || synchronize(&st, "pat".into(), Some(auth.clone()));
        let read = |q| {
            list(
                State(st.clone()),
                Path("pat".into()),
                auth.clone(),
                Query(q),
            )
        };
        sync().await?;
        let all = read(QueryParams {
            per_page: Some(1),
            ..Default::default()
        })
        .await?
        .0;
        assert_eq!(all["total"], 2);
        assert_eq!(all["has_more"], true);
        assert_eq!(all["automatic"], false);
        assert!(!all.to_string().contains(TOKEN));
        let filtered = read(QueryParams {
            owner: "TEAM".into(),
            visibility: "private".into(),
            q: "rust".into(),
            ..Default::default()
        })
        .await?
        .0;
        assert_eq!(filtered["total"], 1);
        assert_eq!(filtered["repositories"][0]["full_name"], "team/blue");
        mode.store(1, SeqCst);
        assert!(sync().await.is_err());
        let failed = read(QueryParams::default()).await?.0;
        assert_eq!(failed["total"], 2);
        assert_eq!(failed["error"], "sync_failed");
        mode.store(2, SeqCst);
        sync().await?;
        let next = read(QueryParams::default()).await?.0;
        assert_eq!(next["total"], 1);
        assert_eq!(next["repositories"][0]["full_name"], "team/blue");
        assert!(next["error"].is_null());
        mode.store(3, SeqCst);
        assert!(sync().await.is_err());
        let hidden = read(QueryParams::default()).await?.0;
        assert_eq!(hidden["total"], 0);
        assert_eq!(hidden["error"], "authorization_denied");
        let _ = schedule(
            State(st.clone()),
            Path("pat".into()),
            auth.clone(),
            Json(Schedule { automatic: true }),
        )
        .await?;
        st.vault.lock().await;
        scheduled(&st).await?;
        st.db
            .with_conn(|c| {
                assert!(c.prepare("SELECT 1 FROM github_repo_sync WHERE automatic=1 AND next_sync<=unixepoch()")?.exists([])?);
                Ok(())
            })
            .await?;
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn github_sync_fences_stale_worker_after_expiry_and_revocation() -> AppResult<()> {
        Database::open_in_memory()?
            .with_conn(|c| {
                c.execute_batch(
                    "
                INSERT INTO project_keys(id,kind,label,ciphertext) VALUES('test','github','test','encrypted');
                INSERT INTO github_repo_sync(account_id,account_version,automatic) VALUES('test',1,1);",
                )?;
                let (stale_job, _) = claim(c, "test".into(), None)?;
                assert!(claim(c, "test".into(), None).is_err());
                c.execute("UPDATE github_repo_sync SET lease_until=0", [])?;
                let (current, _) = claim(c, "test".into(), None)?;
                assert!(publish(c, &stale_job, Snapshot::default()).is_err());
                c.execute("UPDATE project_keys SET version=2 WHERE id='test'", [])?;
                assert!(publish(c, &current, Snapshot::default()).is_err());
                assert!(!c.prepare("SELECT 1 FROM github_repo_sync")?.exists([])?);
                Ok(())
            })
            .await
    }
}
