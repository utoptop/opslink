//! Unified GitHub Account Management & Policy-Enforced GitHub API Gateway (OpsLink 3.3.0).
//!
//! - Reuses existing vault-encrypted `project_keys` (`kind = 'github'`: PAT, OAuth, GitHub App).
//! - Explicitly separates GitHub SSO sign-in identity (`sso_links`) from repository API credentials.
//! - Supports per-key `github.read` / `github.write` scopes, account-level grants, optional repo allowlists,
//!   and independent unattended background execution via `OPSLINK_UNATTENDED_KEY_FILE`.
//! - Never exposes upstream tokens, GitHub App private keys, or Authorization headers to AI or callers.

use super::*;
use crate::{
    ai::redactor::redact_sensitive,
    api::catalog::github_settings,
    security::unattended,
};
use base64::{Engine, engine::general_purpose::STANDARD as B64_STD};
use reqwest::{Client, Method as HttpMethod, redirect::Policy};
use serde::Serialize;
use std::time::Duration;
use zeroize::Zeroizing;

const MAX_READ_BYTES: usize = 256 * 1024;
const MAX_RETURN_BYTES: usize = 64 * 1024;
const GITHUB_API_BASE: &str = "https://api.github.com";

#[cfg(test)]
static TEST_GITHUB_API_BASE: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

#[cfg(test)]
static TEST_GITHUB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
pub(crate) struct TestGithubBaseGuard {
    _lock: tokio::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl Drop for TestGithubBaseGuard {
    fn drop(&mut self) {
        *TEST_GITHUB_API_BASE
            .write()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }
}

#[cfg(test)]
pub(crate) async fn lock_test_github_api_base(base_url: String) -> TestGithubBaseGuard {
    let guard = TEST_GITHUB_LOCK.lock().await;
    *TEST_GITHUB_API_BASE
        .write()
        .unwrap_or_else(|e| e.into_inner()) = Some(base_url);
    TestGithubBaseGuard { _lock: guard }
}

fn api_base() -> String {
    #[cfg(test)]
    if let Some(url) = TEST_GITHUB_API_BASE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        return url.trim_end_matches('/').to_owned();
    }
    GITHUB_API_BASE.to_owned()
}

fn http_client() -> AppResult<Client> {
    #[cfg(test)]
    if TEST_GITHUB_API_BASE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .is_some()
    {
        return Client::builder()
            .user_agent("OpsLink-GitHub-Gateway")
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| AppError::Upstream("Failed to build GitHub test HTTP client".into()));
    }
    let builder = Client::builder()
        .pool_max_idle_per_host(8)
        .pool_idle_timeout(Duration::from_secs(45))
        .user_agent("OpsLink-GitHub-Gateway")
        .redirect(Policy::none())
        .https_only(true)
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(30));
    let builder = crate::security::proxy::apply_to_builder(
        builder,
        crate::security::proxy::ProxyScope::Github,
    )?;
    builder
        .build()
        .map_err(|_| AppError::Upstream("Failed to build GitHub HTTP client".into()))
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/github/accounts", get(list_accounts).post(save_account))
        .route("/github/accounts/{id}", delete(delete_account))
        .route("/github/accounts/{id}/verify", post(verify_account))
}

pub(super) fn key_aad(id: &str) -> String {
    format!("project-key:github:{id}")
}

pub(super) fn infer_auth_kind(id: &str) -> &'static str {
    if id.starts_with("app-") {
        "github_app"
    } else if id.starts_with("oauth-") {
        "oauth"
    } else {
        "pat"
    }
}

pub(super) async fn github_app_fingerprint(st: &AppState, account_id: &str) -> AppResult<String> {
    if !account_id.starts_with("app-") {
        return Ok(String::new());
    }
    if let Some(app_id) = env("OPSLINK_GITHUB_APP_ID") {
        let client_id = env("OPSLINK_GITHUB_APP_CLIENT_ID").unwrap_or_default();
        let slug = env("OPSLINK_GITHUB_APP_SLUG").unwrap_or_default();
        let pk = env("OPSLINK_GITHUB_APP_PRIVATE_KEY").unwrap_or_default();
        let raw = json!(["env", app_id, slug, client_id, blake3::hash(pk.as_bytes()).to_hex().to_string()]);
        return Ok(blake3::hash(raw.to_string().as_bytes()).to_hex().to_string());
    }
    let stored: Option<String> = st
        .db
        .with_conn(|c| {
            Ok(c.query_row(
                "SELECT secret FROM github_registration WHERE id=1",
                [],
                |r| r.get(0),
            )
            .optional()?)
        })
        .await?;
    let Some(cipher) = stored else {
        return Ok(String::new());
    };
    Ok(blake3::hash(cipher.as_bytes()).to_hex().to_string())
}

pub(super) struct GithubSealMaterial {
    pub account_id: String,
    pub aad: String,
    pub encrypted: String,
    pub app_fingerprint: String,
    pub plain_json: Zeroizing<String>,
}

#[derive(Deserialize)]
struct AppReference {
    app_id: String,
    installation: u64,
}

#[derive(Serialize, Deserialize)]
struct SealedGithubPayload {
    auth_kind: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    app_id: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    installation: Option<u64>,
    #[serde(default)]
    private_key: Option<String>,
}

/// Decrypts an existing `project_keys (kind='github')` entry while the vault is unlocked
/// and builds canonical JSON material suitable for sealing into an unattended grant.
pub(super) async fn load_github_account_for_sealing(
    st: &AppState,
    account_id: &str,
) -> AppResult<GithubSealMaterial> {
    let id_q = account_id.to_owned();
    let (ciphertext, _version): (String, i64) = st
        .db
        .with_conn(move |c| {
            c.query_row(
                "SELECT ciphertext, version FROM project_keys WHERE id=? AND kind='github'",
                [id_q],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| bad("Unknown GitHub account"))
        })
        .await?;

    let aad = key_aad(account_id);
    let decrypted = st.vault.decrypt(aad.as_bytes(), &ciphertext).await?;
    let auth_kind = infer_auth_kind(account_id);

    let (app_fp, payload) = if auth_kind == "github_app" {
        let reference: AppReference = serde_json::from_str(&decrypted)
            .map_err(|_| bad("Invalid GitHub App installation reference"))?;
        let app = github_settings(st)
            .await?
            .ok_or_else(|| bad("GitHub App settings are not configured"))?;
        if reference.app_id != app.app_id || reference.installation == 0 {
            return Err(bad("GitHub App installation does not match configured App ID"));
        }
        let fp = github_app_fingerprint(st, account_id).await?;
        let p = SealedGithubPayload {
            auth_kind: "github_app".into(),
            token: None,
            app_id: Some(app.app_id.clone()),
            client_id: Some(app.client_id.clone()),
            installation: Some(reference.installation),
            private_key: Some(app.private_key.clone()),
        };
        (fp, p)
    } else {
        let p = SealedGithubPayload {
            auth_kind: auth_kind.into(),
            token: Some(decrypted.to_string()),
            app_id: None,
            client_id: None,
            installation: None,
            private_key: None,
        };
        (String::new(), p)
    };

    let plain_json = Zeroizing::new(serde_json::to_string(&payload)?);
    Ok(GithubSealMaterial {
        account_id: account_id.to_owned(),
        aad,
        encrypted: ciphertext,
        app_fingerprint: app_fp,
        plain_json,
    })
}

fn sanitize_str(raw: &str, token: &str) -> String {
    let stripped = if !token.is_empty() && raw.contains(token) {
        raw.replace(token, "[REDACTED]")
    } else {
        raw.to_owned()
    };
    redact_sensitive(&stripped)
}

fn sanitize_json(val: Value, token: &str) -> Value {
    match val {
        Value::String(s) => Value::String(sanitize_str(&s, token)),
        Value::Array(arr) => Value::Array(arr.into_iter().map(|v| sanitize_json(v, token)).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "token"
                        | "access_token"
                        | "refresh_token"
                        | "private_key"
                        | "client_secret"
                        | "authorization"
                ) {
                    out.insert(k, Value::String("[REDACTED]".into()));
                } else {
                    out.insert(k, sanitize_json(v, token));
                }
            }
            Value::Object(out)
        }
        other => other,
    }
}

fn bound_utf8_bytes(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_owned(), false);
    }
    let end = s.floor_char_boundary(max_bytes);
    (s[..end].to_owned(), true)
}

struct MintResult {
    token: Zeroizing<String>,
    permissions: Value,
    repository_selection: String,
}

async fn mint_app_installation_token(
    client_id: &str,
    private_key: &str,
    installation: u64,
) -> AppResult<MintResult> {
    let now = chrono::Utc::now().timestamp();
    let jwt = crate::api::projects::github_sign_jwt(client_id, private_key, now)?;
    let url = format!(
        "{}/app/installations/{installation}/access_tokens",
        api_base()
    );
    let resp = http_client()?
        .post(&url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .bearer_auth(jwt.as_str())
        .json(&json!({}))
        .send()
        .await
        .map_err(|_| AppError::Upstream("Unable to reach GitHub API to mint installation token".into()))?;
    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|_| AppError::Upstream("Failed reading GitHub installation token response".into()))?;
    if !status.is_success() {
        return Err(AppError::Structured {
            status: StatusCode::BAD_GATEWAY,
            code: "GITHUB_UPSTREAM_ERROR".into(),
            message: format!("GitHub App installation token mint failed (HTTP {})", status.as_u16()),
            details: json!({"upstream_status": status.as_u16()}),
        });
    }
    let mut val: Value = serde_json::from_slice(&bytes)
        .map_err(|_| AppError::Upstream("Invalid GitHub installation token JSON".into()))?;
    let raw_tok = val["token"]
        .take()
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| AppError::Upstream("Missing token in GitHub installation response".into()))?;
    let token = Zeroizing::new(raw_tok);
    if !(8..=8192).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(AppError::Upstream("Invalid GitHub installation token format".into()));
    }
    let permissions = val.get("permissions").cloned().unwrap_or_else(|| json!({}));
    let repository_selection = val
        .get("repository_selection")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    Ok(MintResult {
        token,
        permissions,
        repository_selection,
    })
}

struct GithubHttpResult {
    status: u16,
    ok: bool,
    body_raw: Vec<u8>,
    truncated_read: bool,
    oauth_scopes: Vec<String>,
    rate_limit_remaining: Option<i64>,
    rate_limit_limit: Option<i64>,
}

async fn raw_github_request(
    method: HttpMethod,
    path: &str,
    query: &[(String, String)],
    body: Option<&Value>,
    token: &str,
) -> AppResult<GithubHttpResult> {
    let url = format!("{}{}", api_base(), path);
    let mut req = http_client()?
        .request(method, &url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .bearer_auth(token);
    if !query.is_empty() {
        req = req.query(query);
    }
    if let Some(b) = body {
        req = req.json(b);
    }
    let mut resp = req
        .send()
        .await
        .map_err(|_| AppError::Structured {
            status: StatusCode::BAD_GATEWAY,
            code: "GITHUB_NETWORK_ERROR".into(),
            message: "Unable to reach GitHub API. Check server network connectivity.".into(),
            details: Value::Null,
        })?;
    let status = resp.status().as_u16();
    let ok = resp.status().is_success();
    let oauth_scopes: Vec<String> = resp
        .headers()
        .get("x-oauth-scopes")
        .and_then(|h| h.to_str().ok())
        .map(|s| {
            s.split(',')
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let rate_limit_remaining = resp
        .headers()
        .get("x-ratelimit-remaining")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok());
    let rate_limit_limit = resp
        .headers()
        .get("x-ratelimit-limit")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok());

    let mut buf = Vec::new();
    let mut truncated_read = false;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| AppError::Upstream("Error reading GitHub API response stream".into()))?
    {
        if buf.len() + chunk.len() > MAX_READ_BYTES {
            let take = MAX_READ_BYTES.saturating_sub(buf.len());
            buf.extend_from_slice(&chunk[..take]);
            truncated_read = true;
            break;
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(GithubHttpResult {
        status,
        ok,
        body_raw: buf,
        truncated_read,
        oauth_scopes,
        rate_limit_remaining,
        rate_limit_limit,
    })
}

fn parse_github_error_message(body_raw: &[u8], status: u16, token: &str) -> (String, Value) {
    if let Ok(v) = serde_json::from_slice::<Value>(body_raw) {
        let clean = sanitize_json(v, token);
        let msg = clean
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("GitHub API error")
            .to_owned();
        (format!("GitHub API HTTP {status}: {msg}"), clean)
    } else {
        let raw = String::from_utf8_lossy(body_raw);
        let clean = sanitize_str(&raw, token);
        let (bounded, _) = bound_utf8_bytes(&clean, 512);
        (format!("GitHub API HTTP {status}"), json!({"raw": bounded}))
    }
}

// ============================================================================
// 1. Unified GitHub Account Management API (Admin / UnlockedAuth)
// ============================================================================

pub(super) fn list_bound_accounts_conn(c: &Connection) -> AppResult<Vec<Value>> {
    let mut stmt = c.prepare(
        "SELECT pk.id, pk.label, pk.version, pk.updated, pk.verified, \
                COALESCE(m.auth_kind, CASE WHEN pk.id LIKE 'app-%' THEN 'github_app' WHEN pk.id LIKE 'oauth-%' THEN 'oauth' ELSE 'pat' END), \
                COALESCE(m.github_login, ''), COALESCE(m.account_type, ''), \
                COALESCE(m.scopes_json, '[]'), COALESCE(m.permissions_json, '{}'), \
                COALESCE(m.private_repos_access, 0), COALESCE(m.orgs_json, '[]'), \
                m.installation_id, m.app_id, COALESCE(m.repository_selection, ''), \
                m.last_error, COALESCE(m.verified_at, pk.verified), \
                (SELECT count(*) FROM access_key_github_grants g \
                   JOIN access_key_profiles p ON p.key_kind=g.key_kind AND p.key_id=g.key_id \
                  WHERE g.account_id=pk.id AND p.run_mode='unattended') \
         FROM project_keys pk \
         LEFT JOIN github_account_meta m ON m.account_id = pk.id \
         WHERE pk.kind = 'github' \
         ORDER BY pk.label, pk.id",
    )?;
    let rows = stmt
        .query_map([], |r| {
            let id: String = r.get(0)?;
            let scopes_raw: String = r.get(8)?;
            let perms_raw: String = r.get(9)?;
            let orgs_raw: String = r.get(11)?;
            let scopes: Value = serde_json::from_str(&scopes_raw).unwrap_or_else(|_| json!([]));
            let permissions: Value = serde_json::from_str(&perms_raw).unwrap_or_else(|_| json!({}));
            let orgs: Value = serde_json::from_str(&orgs_raw).unwrap_or_else(|_| json!([]));
            let verified_at: Option<i64> = r.get(16)?;
            Ok(json!({
                "account_id": id,
                "id": id,
                "label": r.get::<_, String>(1)?,
                "version": r.get::<_, i64>(2)?,
                "updated": r.get::<_, i64>(3)?,
                "verified": r.get::<_, Option<i64>>(4)?,
                "auth_kind": r.get::<_, String>(5)?,
                "purpose": "repo_access",
                "github_login": r.get::<_, String>(6)?,
                "account_type": r.get::<_, String>(7)?,
                "scopes": scopes,
                "permissions": permissions,
                "private_repos_access": r.get::<_, i64>(10)? != 0,
                "orgs": orgs,
                "installation_id": r.get::<_, Option<i64>>(12)?,
                "app_id": r.get::<_, Option<String>>(13)?,
                "repository_selection": r.get::<_, String>(14)?,
                "last_error": r.get::<_, Option<String>>(15)?,
                "verified_at": verified_at,
                "status": if r.get::<_, Option<String>>(15)?.is_some() {
                    "error"
                } else if verified_at.is_some() {
                    "verified"
                } else {
                    "unverified"
                },
                "unattended_keys_count": r.get::<_, i64>(17)?,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub(crate) fn sso_separation_summary(c: &Connection) -> AppResult<Value> {
    let configured = env("OPSLINK_GITHUB_SSO_CLIENT_ID").is_some()
        && env("OPSLINK_GITHUB_SSO_CLIENT_SECRET").is_some();
    let mut stmt = c.prepare(
        "SELECT username, created FROM sso_links WHERE provider='github' ORDER BY username",
    )?;
    let linked: Vec<Value> = stmt
        .query_map([], |r| {
            Ok(json!({
                "username": r.get::<_, String>(0)?,
                "linked_at": r.get::<_, i64>(1)?,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(json!({
        "configured": configured,
        "linked_users": linked,
        "purpose": "signin_only",
        "grants_repo_access": false,
        "note": "GitHub SSO 仅用于账号登录身份验证，不保存上游 Access Token，也不会自动授予仓库或组织访问权限。仓库与 GitHub API 调用请使用下方已绑定的仓库访问凭据（PAT / GitHub App）。"
    }))
}

pub(crate) fn query_affected_unattended_github_keys(
    c: &Connection,
    account_id: &str,
) -> AppResult<Vec<Value>> {
    let mut stmt = c.prepare(
        "SELECT g.key_kind, g.key_id, p.workspace_id, \
                COALESCE(ck.name, wk.name, g.key_id), \
                COALESCE(ck.hint, wk.hint, '') \
         FROM access_key_github_grants g \
         JOIN access_key_profiles p ON p.key_kind=g.key_kind AND p.key_id=g.key_id \
         LEFT JOIN client_keys ck ON g.key_kind='client' AND ck.id=g.key_id AND ck.revoked IS NULL AND ck.expires>unixepoch() \
         LEFT JOIN ws_keys wk ON g.key_kind='workspace' AND wk.id=g.key_id AND wk.revoked IS NULL AND wk.disabled=0 AND wk.expires>unixepoch() \
         WHERE g.account_id=? AND p.run_mode='unattended' AND (ck.id IS NOT NULL OR wk.id IS NOT NULL) \
         ORDER BY p.workspace_id, g.key_id",
    )?;
    let rows = stmt
        .query_map([account_id], |r| {
            Ok(json!({
                "key_kind": r.get::<_, String>(0)?,
                "key_id": r.get::<_, String>(1)?,
                "workspace_id": r.get::<_, String>(2)?,
                "name": r.get::<_, String>(3)?,
                "hint": r.get::<_, String>(4)?,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

async fn list_accounts(State(st): State<AppState>, _auth: UnlockedAuth) -> AppResult<Json<Value>> {
    let app_cfg = github_settings(&st).await.ok().flatten();
    let app_info = json!({
        "configured": app_cfg.is_some(),
        "slug": app_cfg.as_ref().map(|a| a.slug.clone()),
        "app_id": app_cfg.as_ref().map(|a| a.app_id.clone()),
        "install_url": app_cfg.as_ref().map(|a| format!("https://github.com/apps/{}/installations/new", a.slug)),
    });
    let (sso, accounts) = st
        .db
        .with_conn(|c| Ok((sso_separation_summary(c)?, list_bound_accounts_conn(c)?)))
        .await?;
    Ok(Json(json!({
        "sso": sso,
        "github_app": app_info,
        "accounts": accounts,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveGithubAccountReq {
    id: Option<String>,
    version: Option<i64>,
    label: String,
    token: String,
    #[serde(default)]
    verify: bool,
}

async fn save_account(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(input): Json<SaveGithubAccountReq>,
) -> AppResult<Json<Value>> {
    let token = Zeroizing::new(input.token);
    let label = input.label.trim().to_owned();
    let raw = token.trim();
    if label.is_empty()
        || label.chars().count() > 60
        || label.chars().any(char::is_control)
        || !(8..=4096).contains(&raw.len())
        || !raw.bytes().all(|b| b.is_ascii_graphic())
        || label.contains(raw)
    {
        return Err(bad("请输入有效的 GitHub 账户名称和完整 Token，请勿将令牌用作名称"));
    }
    if input
        .id
        .as_deref()
        .is_some_and(|v| v.starts_with("oauth-") || v.starts_with("app-"))
    {
        return Err(bad("GitHub App / OAuth 连接请通过 GitHub 重新授权"));
    }
    let create = input.id.is_none();
    let id = input.id.unwrap_or_else(|| Uuid::new_v4().to_string());
    let aad = key_aad(&id);
    let ciphertext = st.vault.encrypt(aad.as_bytes(), raw).await?;
    let actor = auth.session.identity.username.clone();
    let id_db = id.clone();
    let label_db = label.clone();
    let version_in = input.version;

    let (version, affected) = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            if tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM project_keys WHERE label=? AND id!=?)",
                params![label_db, id_db],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(bad("该 GitHub 账户名称已存在"));
            }
            let new_ver = if create {
                tx.execute(
                    "INSERT INTO project_keys(id, kind, label, ciphertext) VALUES(?, 'github', ?, ?)",
                    params![id_db, label_db, ciphertext],
                )?;
                tx.execute(
                    "INSERT INTO github_account_meta(account_id, auth_kind, updated_at) \
                     VALUES(?, 'pat', unixepoch()) \
                     ON CONFLICT(account_id) DO UPDATE SET auth_kind='pat', updated_at=unixepoch()",
                    [&id_db],
                )?;
                1
            } else {
                let running: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM project_releases WHERE key_id=? AND status='running')",
                    [&id_db],
                    |r| r.get(0),
                )?;
                if running {
                    return Err(AppError::Conflict("有正在运行的部署任务依赖该 GitHub 凭据".into()));
                }
                let updated = if let Some(v) = version_in {
                    tx.execute(
                        "UPDATE project_keys SET label=?, ciphertext=?, version=version+1, verified=NULL, updated=unixepoch() \
                         WHERE id=? AND kind='github' AND version=?",
                        params![label_db, ciphertext, id_db, v],
                    )?
                } else {
                    tx.execute(
                        "UPDATE project_keys SET label=?, ciphertext=?, version=version+1, verified=NULL, updated=unixepoch() \
                         WHERE id=? AND kind='github'",
                        params![label_db, ciphertext, id_db],
                    )?
                };
                if updated != 1 {
                    return Err(stale());
                }
                tx.query_row(
                    "SELECT version FROM project_keys WHERE id=?",
                    [&id_db],
                    |r| r.get::<_, i64>(0),
                )?
            };
            tx.execute(
                "INSERT INTO jobs(kind, target, actor, finished, status) VALUES(?, ?, ?, unixepoch(), 'success')",
                params![
                    if create { "github.account.create" } else { "github.account.rotate" },
                    &id_db,
                    &actor
                ],
            )?;
            let affected = if create {
                Vec::new()
            } else {
                query_affected_unattended_github_keys(&tx, &id_db)?
            };
            tx.commit()?;
            Ok((new_ver, affected))
        })
        .await?;

    let verification = if input.verify {
        Some(verify_account_inner(&st, &id, &auth.session.identity.username).await?)
    } else {
        None
    };

    Ok(Json(json!({
        "ok": true,
        "id": id,
        "account_id": id,
        "version": version,
        "affected_unattended_keys": affected,
        "verification": verification,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteGithubAccountReq {
    version: i64,
    confirm: String,
}

async fn delete_account(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<DeleteGithubAccountReq>,
) -> AppResult<Json<Value>> {
    let removed = id.clone();
    let actor = auth.session.identity.username;
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            if tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM project_releases WHERE key_id=? AND status='running')",
                [&id],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(AppError::Conflict("有正在运行的部署任务依赖该 GitHub 凭据".into()));
            }
            if tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM project_services WHERE key_id=?)",
                [&id],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(AppError::Conflict(
                    "有部署服务正在引用此 GitHub 账户，请先切换服务凭据".into(),
                ));
            }
            if tx.execute(
                "DELETE FROM project_keys WHERE id=? AND kind='github' AND version=? AND label=?",
                params![id, req.version, req.confirm],
            )? != 1
            {
                return Err(stale());
            }
            tx.execute(
                "INSERT INTO jobs(kind, target, actor, finished, status) VALUES('github.account.delete', ?, ?, unixepoch(), 'success')",
                params![id, actor],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    crate::api::projects::github_forget_tokens(&st, &removed).await;
    Ok(Json(json!({"removed": true, "id": removed})))
}

pub(crate) async fn verify_account_inner(
    st: &AppState,
    account_id: &str,
    actor: &str,
) -> AppResult<Value> {
    crate::api::projects::github_forget_tokens(st, account_id).await;
    let id_q = account_id.to_owned();
    let (version, ciphertext): (i64, String) = st
        .db
        .with_conn(move |c| {
            c.query_row(
                "SELECT version, ciphertext FROM project_keys WHERE id=? AND kind='github'",
                [id_q],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| bad("Unknown GitHub account"))
        })
        .await?;

    let aad = key_aad(account_id);
    let plain = st.vault.decrypt(aad.as_bytes(), &ciphertext).await?;
    let auth_kind = infer_auth_kind(account_id);

    let (
        github_login,
        account_type,
        scopes,
        permissions,
        private_repos_access,
        orgs,
        installation_id,
        app_id,
        repository_selection,
        rate_remaining,
        rate_limit,
    ) = if auth_kind == "github_app" {
        let reference: AppReference = serde_json::from_str(&plain)
            .map_err(|_| bad("Invalid GitHub App installation reference"))?;
        let app = github_settings(st)
            .await?
            .ok_or_else(|| bad("GitHub App settings are not configured"))?;
        if reference.app_id != app.app_id || reference.installation == 0 {
            return Err(bad("GitHub App installation does not match configured App ID"));
        }
        let minted = mint_app_installation_token(&app.client_id, &app.private_key, reference.installation).await?;
        let repos_res = raw_github_request(
            HttpMethod::GET,
            "/installation/repositories",
            &[("per_page".into(), "30".into())],
            None,
            &minted.token,
        )
        .await?;
        if !repos_res.ok {
            let (msg, details) =
                parse_github_error_message(&repos_res.body_raw, repos_res.status, &minted.token);
            record_verify_error(st, account_id, auth_kind, &msg).await;
            return Err(AppError::Structured {
                status: StatusCode::BAD_GATEWAY,
                code: "GITHUB_VERIFY_FAILED".into(),
                message: msg,
                details: json!({"upstream_status": repos_res.status, "upstream_error": details}),
            });
        }
        let body: Value = serde_json::from_slice(&repos_res.body_raw)
            .map_err(|_| AppError::Upstream("Invalid GitHub installation repositories JSON".into()))?;
        let repos = body["repositories"].as_array().cloned().unwrap_or_default();
        let mut login = String::new();
        let mut acc_type = String::from("Installation");
        let mut org_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut has_private = false;
        for repo in &repos {
            if repo["private"].as_bool() == Some(true) {
                has_private = true;
            }
            if let Some(ol) = repo["owner"]["login"].as_str() {
                if login.is_empty() {
                    login = ol.to_owned();
                    acc_type = repo["owner"]["type"]
                        .as_str()
                        .unwrap_or("Installation")
                        .to_owned();
                }
                if repo["owner"]["type"].as_str() == Some("Organization") {
                    org_set.insert(ol.to_owned());
                }
            }
        }
        let mut scopes_vec: Vec<String> = Vec::new();
        if let Some(pm) = minted.permissions.as_object() {
            for (k, v) in pm {
                if let Some(level) = v.as_str() {
                    scopes_vec.push(format!("{k}:{level}"));
                    if k == "contents" && matches!(level, "read" | "write") {
                        // Installation with contents permission can access any private repos installed
                        has_private = has_private || minted.repository_selection == "all" || !repos.is_empty();
                    }
                }
            }
        }
        scopes_vec.sort();
        (
            login,
            acc_type,
            scopes_vec,
            minted.permissions,
            has_private,
            org_set.into_iter().collect::<Vec<_>>(),
            Some(reference.installation as i64),
            Some(reference.app_id),
            minted.repository_selection,
            repos_res.rate_limit_remaining,
            repos_res.rate_limit_limit,
        )
    } else {
        let user_res = raw_github_request(HttpMethod::GET, "/user", &[], None, &plain).await?;
        if !user_res.ok {
            let (msg, details) =
                parse_github_error_message(&user_res.body_raw, user_res.status, &plain);
            record_verify_error(st, account_id, auth_kind, &msg).await;
            return Err(AppError::Structured {
                status: StatusCode::BAD_GATEWAY,
                code: "GITHUB_VERIFY_FAILED".into(),
                message: msg,
                details: json!({"upstream_status": user_res.status, "upstream_error": details}),
            });
        }
        let user_val: Value = serde_json::from_slice(&user_res.body_raw)
            .map_err(|_| AppError::Upstream("Invalid GitHub /user JSON".into()))?;
        let login = user_val["login"]
            .as_str()
            .ok_or_else(|| bad("GitHub Token 未返回有效账户 login"))?
            .to_owned();
        let acc_type = user_val["type"].as_str().unwrap_or("User").to_owned();

        // Probe private repo visibility cleanly (works for both classic PAT and fine-grained PAT!)
        let priv_res = raw_github_request(
            HttpMethod::GET,
            "/user/repos",
            &[
                ("visibility".into(), "private".into()),
                ("affiliation".into(), "owner,collaborator,organization_member".into()),
                ("per_page".into(), "1".into()),
            ],
            None,
            &plain,
        )
        .await;
        let has_private_probe = priv_res.as_ref().is_ok_and(|r| {
            r.ok && serde_json::from_slice::<Value>(&r.body_raw)
                .ok()
                .and_then(|v| v.as_array().map(|a| !a.is_empty()))
                .unwrap_or(false)
        });
        let has_repo_scope = user_res
            .oauth_scopes
            .iter()
            .any(|s| s == "repo" || s == "repo:all");
        let private_access = has_repo_scope || has_private_probe;

        // Probe accessible organizations
        let orgs_res = raw_github_request(
            HttpMethod::GET,
            "/user/orgs",
            &[("per_page".into(), "30".into())],
            None,
            &plain,
        )
        .await;
        let orgs: Vec<String> = orgs_res
            .ok()
            .filter(|r| r.ok)
            .and_then(|r| serde_json::from_slice::<Value>(&r.body_raw).ok())
            .and_then(|v| v.as_array().cloned())
            .map(|arr| {
                arr.into_iter()
                    .filter_map(|o| o["login"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();

        let token_kind = if plain.starts_with("github_pat_") {
            "fine_grained_pat"
        } else if plain.starts_with("ghp_") {
            "classic_pat"
        } else if plain.starts_with("gho_") {
            "oauth_token"
        } else {
            auth_kind
        };
        let perms = json!({
            "token_kind": token_kind,
            "oauth_scopes": user_res.oauth_scopes,
            "private_repos_probe": has_private_probe,
            "orgs_count": orgs.len(),
        });
        let scopes_out = if user_res.oauth_scopes.is_empty() && token_kind == "fine_grained_pat" {
            let mut inferred = vec!["fine_grained".to_owned()];
            if private_access {
                inferred.push("private_repos".to_owned());
            }
            inferred
        } else {
            user_res.oauth_scopes
        };
        (
            login,
            acc_type,
            scopes_out,
            perms,
            private_access,
            orgs,
            None,
            None,
            String::new(),
            user_res.rate_limit_remaining,
            user_res.rate_limit_limit,
        )
    };

    let id_save = account_id.to_owned();
    let actor_save = actor.to_owned();
    let ak_save = auth_kind.to_owned();
    let login_save = github_login.clone();
    let type_save = account_type.clone();
    let scopes_json = json!(scopes).to_string();
    let perms_json = permissions.to_string();
    let orgs_json = json!(orgs).to_string();
    let sel_save = repository_selection.clone();
    let app_id_save = app_id.clone();

    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            if tx.execute(
                "UPDATE project_keys SET verified=unixepoch() WHERE id=? AND kind='github' AND version=?",
                params![id_save, version],
            )? != 1
            {
                return Err(stale());
            }
            tx.execute(
                "INSERT INTO github_account_meta(\
                    account_id, auth_kind, github_login, account_type, scopes_json, permissions_json, \
                    private_repos_access, orgs_json, installation_id, app_id, repository_selection, \
                    last_error, verified_at, updated_at\
                 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, unixepoch(), unixepoch()) \
                 ON CONFLICT(account_id) DO UPDATE SET \
                    auth_kind=excluded.auth_kind, github_login=excluded.github_login, \
                    account_type=excluded.account_type, scopes_json=excluded.scopes_json, \
                    permissions_json=excluded.permissions_json, \
                    private_repos_access=excluded.private_repos_access, orgs_json=excluded.orgs_json, \
                    installation_id=excluded.installation_id, app_id=excluded.app_id, \
                    repository_selection=excluded.repository_selection, last_error=NULL, \
                    verified_at=unixepoch(), updated_at=unixepoch()",
                params![
                    id_save,
                    ak_save,
                    login_save,
                    type_save,
                    scopes_json,
                    perms_json,
                    if private_repos_access { 1 } else { 0 },
                    orgs_json,
                    installation_id,
                    app_id_save,
                    sel_save,
                ],
            )?;
            tx.execute(
                "INSERT INTO jobs(kind, target, actor, finished, status) VALUES('github.account.verify', ?, ?, unixepoch(), 'success')",
                params![id_save, actor_save],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await?;

    Ok(json!({
        "verified": true,
        "account_id": account_id,
        "auth_kind": auth_kind,
        "purpose": "repo_access",
        "github_login": github_login,
        "account_type": account_type,
        "scopes": scopes,
        "permissions": permissions,
        "private_repos_access": private_repos_access,
        "orgs": orgs,
        "installation_id": installation_id,
        "repository_selection": repository_selection,
        "rate_limit_remaining": rate_remaining,
        "rate_limit_limit": rate_limit,
    }))
}

async fn record_verify_error(st: &AppState, account_id: &str, auth_kind: &str, msg: &str) {
    let id = account_id.to_owned();
    let ak = auth_kind.to_owned();
    let err_msg = msg.chars().take(240).collect::<String>();
    let _ = st
        .db
        .with_conn(move |c| {
            c.execute(
                "INSERT INTO github_account_meta(account_id, auth_kind, last_error, updated_at) \
                 VALUES(?, ?, ?, unixepoch()) \
                 ON CONFLICT(account_id) DO UPDATE SET last_error=excluded.last_error, updated_at=unixepoch()",
                params![id, ak, err_msg],
            )?;
            Ok(())
        })
        .await;
}

async fn verify_account(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let res = verify_account_inner(&st, &id, &auth.session.identity.username).await?;
    Ok(Json(res))
}

// ============================================================================
// 2. Per-Key Grant Loading & Token Resolution (Manual + Unattended)
// ============================================================================

#[derive(Clone, Debug)]
pub(super) struct GithubKeyContext {
    pub key_kind: String,
    pub admission: (i64,i64),
    pub key_id: String,
    pub run_mode: String,
    pub allow_read_scope: bool,
    pub allow_write_scope: bool,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub(super) struct GithubGrantRow {
    pub account_id: String,
    pub label: String,
    pub auth_kind: String,
    pub ciphertext: String,
    pub permission_preset: String,
    pub allow_read: bool,
    pub allow_write: bool,
    pub allow_delete: String,
    pub repo_allowlist: Vec<String>,
    pub generation: Option<String>,
    pub binding: Option<String>,
    pub sealed: Option<String>,
    pub github_login: String,
    pub account_type: String,
    pub scopes: Vec<String>,
    pub private_repos_access: bool,
    pub orgs: Vec<String>,
    pub verified_at: Option<i64>,
}

impl GithubGrantRow {
    pub(super) fn unattended_ready(&self) -> bool {
        self.generation.is_some() && self.binding.is_some() && self.sealed.is_some()
    }
}

pub(super) fn load_key_github_grants(
    c: &Connection,
    key_kind: &str,
    key_id: &str,
) -> AppResult<Vec<GithubGrantRow>> {
    let mut stmt = c.prepare(
        "SELECT g.account_id, pk.label, pk.ciphertext, \
                COALESCE(m.auth_kind, CASE WHEN pk.id LIKE 'app-%' THEN 'github_app' WHEN pk.id LIKE 'oauth-%' THEN 'oauth' ELSE 'pat' END), \
                g.permission_preset, g.allow_read, g.allow_write, g.allow_delete, g.repo_allowlist_json, \
                g.generation, g.binding, g.sealed, \
                COALESCE(m.github_login, ''), COALESCE(m.account_type, ''), \
                COALESCE(m.scopes_json, '[]'), COALESCE(m.private_repos_access, 0), \
                COALESCE(m.orgs_json, '[]'), COALESCE(m.verified_at, pk.verified) \
         FROM access_key_github_grants g \
         JOIN project_keys pk ON pk.id = g.account_id AND pk.kind = 'github' \
         LEFT JOIN github_account_meta m ON m.account_id = pk.id \
         WHERE g.key_kind = ? AND g.key_id = ? \
         ORDER BY pk.label, g.account_id",
    )?;
    let rows = stmt
        .query_map(params![key_kind, key_id], |r| {
            let allowlist_raw: String = r.get(8)?;
            let scopes_raw: String = r.get(14)?;
            let orgs_raw: String = r.get(16)?;
            Ok(GithubGrantRow {
                account_id: r.get(0)?,
                label: r.get(1)?,
                ciphertext: r.get(2)?,
                auth_kind: r.get(3)?,
                permission_preset: r.get(4)?,
                allow_read: r.get::<_, i64>(5)? != 0,
                allow_write: r.get::<_, i64>(6)? != 0,
                allow_delete: r.get(7)?,
                repo_allowlist: serde_json::from_str(&allowlist_raw).unwrap_or_default(),
                generation: r.get(9)?,
                binding: r.get(10)?,
                sealed: r.get(11)?,
                github_login: r.get(12)?,
                account_type: r.get(13)?,
                scopes: serde_json::from_str(&scopes_raw).unwrap_or_default(),
                private_repos_access: r.get::<_, i64>(15)? != 0,
                orgs: serde_json::from_str(&orgs_raw).unwrap_or_default(),
                verified_at: r.get(17)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

async fn resolve_grant(
    st: &AppState,
    ctx: &GithubKeyContext,
    requested_account_id: &str,
) -> AppResult<GithubGrantRow> {
    let kk = ctx.key_kind.clone();
    let kid = ctx.key_id.clone();
    let grants = st
        .db
        .with_conn(move |c| load_key_github_grants(c, &kk, &kid))
        .await?;
    if grants.is_empty() {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "CLIENT_SCOPE".into(),
            message: "No GitHub accounts are authorized for this key. Assign a GitHub account in OpsLink Access Center.".into(),
            details: json!({"missing_scope": "github.read", "reason": "no_github_account_grants"}),
        });
    }
    if requested_account_id.is_empty() {
        if grants.len() == 1 {
            return Ok(grants.into_iter().next().unwrap());
        }
        return Err(bad(
            "Multiple GitHub accounts are authorized; pass account_id (call github_accounts_list first)",
        ));
    }
    grants
        .into_iter()
        .find(|g| g.account_id == requested_account_id || g.label.eq_ignore_ascii_case(requested_account_id))
        .ok_or_else(|| AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "CLIENT_SCOPE".into(),
            message: format!("GitHub account '{requested_account_id}' is not authorized for this key"),
            details: json!({
                "account_id": requested_account_id,
                "reason": "github_account_not_granted"
            }),
        })
}

async fn resolve_bearer_token(
    st: &AppState,
    ctx: &GithubKeyContext,
    grant: &GithubGrantRow,
) -> AppResult<(Zeroizing<String>, String)> {
    let aad = key_aad(&grant.account_id);
    let is_unattended = ctx.run_mode == "unattended";

    if is_unattended {
        if let (Some(generation), Some(binding), Some(sealed)) = (
            grant.generation.as_deref(),
            grant.binding.as_deref(),
            grant.sealed.as_deref(),
        ) {
            let app_fp = github_app_fingerprint(st, &grant.account_id).await?;
            let plain = unattended::open_github_grant(
                st,
                &ctx.key_kind,
                &ctx.key_id,
                &grant.account_id,
                &aad,
                &grant.ciphertext,
                &app_fp,
                generation,
                binding,
                sealed,
            )
            .await
            .map_err(|_| AppError::Structured {
                status: StatusCode::LOCKED,
                code: "VAULT_LOCKED".into(),
                message: "Unattended GitHub grant could not be opened (key_file missing or credential rotated). Re-seal in Access Center.".into(),
                details: json!({"run_mode": "unattended", "account_id": grant.account_id}),
            })?;
            let payload: SealedGithubPayload = serde_json::from_str(&plain).map_err(|_| {
                AppError::Internal("Corrupted sealed GitHub payload".into())
            })?;
            if payload.auth_kind == "github_app" {
                let client_id = payload.client_id.as_deref().ok_or_else(|| {
                    AppError::Internal("Missing client_id in sealed GitHub App payload".into())
                })?;
                let private_key = payload.private_key.as_deref().ok_or_else(|| {
                    AppError::Internal("Missing private_key in sealed GitHub App payload".into())
                })?;
                let installation = payload.installation.filter(|i| *i > 0).ok_or_else(|| {
                    AppError::Internal("Missing installation in sealed GitHub App payload".into())
                })?;
                let minted = mint_app_installation_token(client_id, private_key, installation).await?;
                return Ok((minted.token, "github_app".into()));
            }
            let tok = payload.token.ok_or_else(|| {
                AppError::Internal("Missing token in sealed GitHub payload".into())
            })?;
            return Ok((Zeroizing::new(tok), payload.auth_kind));
        }
        // Unattended key whose grant was invalidated (e.g. rotated credential not yet re-sealed)
        if !st.vault.is_unlocked().await {
            return Err(AppError::Structured {
                status: StatusCode::LOCKED,
                code: "VAULT_LOCKED".into(),
                message: "GitHub credential was rotated or not sealed for unattended mode. Re-seal in Access Center while vault is unlocked.".into(),
                details: json!({"run_mode": "unattended", "account_id": grant.account_id}),
            });
        }
    } else if !st.vault.is_unlocked().await {
        return Err(AppError::Structured {
            status: StatusCode::LOCKED,
            code: "VAULT_LOCKED".into(),
            message: "Vault is locked. Unlock OpsLink or switch this key to unattended mode in Access Center.".into(),
            details: json!({"run_mode": "manual", "account_id": grant.account_id}),
        });
    }

    // Vault is unlocked -> decrypt directly from project_keys
    let decrypted = st.vault.decrypt(aad.as_bytes(), &grant.ciphertext).await?;
    let auth_kind = infer_auth_kind(&grant.account_id);
    if auth_kind == "github_app" {
        let reference: AppReference = serde_json::from_str(&decrypted)
            .map_err(|_| bad("Invalid GitHub App installation reference"))?;
        let app = github_settings(st)
            .await?
            .ok_or_else(|| bad("GitHub App settings are not configured"))?;
        if reference.app_id != app.app_id || reference.installation == 0 {
            return Err(bad("GitHub App installation mismatch"));
        }
        let minted = mint_app_installation_token(&app.client_id, &app.private_key, reference.installation).await?;
        Ok((minted.token, "github_app".into()))
    } else {
        Ok((decrypted, auth_kind.into()))
    }
}

fn valid_github_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s != "."
        && s != ".."
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn repo_allowed(allowlist: &[String], owner: &str, repo: &str) -> bool {
    if allowlist.is_empty() {
        return true;
    }
    let full = format!("{owner}/{repo}");
    allowlist.iter().any(|entry| {
        let e = entry.trim();
        if let Some(prefix) = e.strip_suffix("/*") {
            prefix.eq_ignore_ascii_case(owner)
        } else {
            e.eq_ignore_ascii_case(&full)
        }
    })
}

fn parse_owner_repo(args: &Value) -> AppResult<(String, String)> {
    let raw_owner = args.get("owner").and_then(Value::as_str).unwrap_or("").trim();
    let raw_repo = args.get("repo").and_then(Value::as_str).unwrap_or("").trim();
    let (owner, repo) = if raw_owner.is_empty() {
        let Some((o, r)) = raw_repo.split_once('/') else {
            return Err(bad("Provide owner and repo (or repo in 'owner/name' format)"));
        };
        (o.trim(), r.trim())
    } else {
        (raw_owner, raw_repo)
    };
    if !valid_github_segment(owner) || !valid_github_segment(repo) {
        return Err(bad("Invalid GitHub owner or repository name"));
    }
    Ok((owner.to_owned(), repo.to_owned()))
}

fn compact_repo(r: &Value, token: &str) -> Value {
    json!({
        "id": r["id"],
        "name": r["name"],
        "full_name": r["full_name"],
        "owner": r["owner"]["login"],
        "owner_type": r["owner"]["type"],
        "private": r["private"].as_bool().unwrap_or(false),
        "visibility": r["visibility"].as_str().unwrap_or(if r["private"].as_bool().unwrap_or(false) { "private" } else { "public" }),
        "default_branch": r["default_branch"],
        "description": r["description"].as_str().map(|s| sanitize_str(s, token)),
        "html_url": r["html_url"],
        "language": r["language"],
        "archived": r["archived"].as_bool().unwrap_or(false),
        "disabled": r["disabled"].as_bool().unwrap_or(false),
        "permissions": r["permissions"],
        "pushed_at": r["pushed_at"],
        "updated_at": r["updated_at"],
    })
}

// ============================================================================
// 3. Cross-Client Tools Execution
// ============================================================================

pub(super) async fn tool_github_accounts_list(
    st: &AppState,
    ctx: &GithubKeyContext,
) -> AppResult<Value> {
    if !ctx.allow_read_scope {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "CLIENT_SCOPE".into(),
            message: "Key lacks 'github.read' scope".into(),
            details: json!({"missing_scope": "github.read", "denied_tool": "github_accounts_list"}),
        });
    }
    let kk = ctx.key_kind.clone();
    let kid = ctx.key_id.clone();
    let grants = st
        .db
        .with_conn(move |c| load_key_github_grants(c, &kk, &kid))
        .await?;
    let accounts: Vec<Value> = grants
        .into_iter()
        .map(|g| {
            let mut levels = Vec::new();
            if g.allow_read && ctx.allow_read_scope {
                levels.push("read");
            }
            if g.allow_write && ctx.allow_write_scope {
                levels.push("write");
            }
            json!({
                "account_id": g.account_id,
                "label": g.label,
                "auth_kind": g.auth_kind,
                "purpose": "repo_access",
                "github_login": g.github_login,
                "account_type": g.account_type,
                "private_repos_access": g.private_repos_access,
                "orgs": g.orgs,
                "scopes": g.scopes,
                "allowed_levels": levels,
                "allow_delete": g.allow_delete,
                "repo_allowlist": g.repo_allowlist,
                "unattended_ready": ctx.run_mode == "unattended" && g.unattended_ready(),
                "verified_at": g.verified_at,
            })
        })
        .collect();
    Ok(json!({
        "accounts": accounts,
        "run_mode": ctx.run_mode,
        "sso_note": "SSO sign-in links never grant repository access; only bound repository accounts authorized for this key are listed."
    }))
}

pub(super) async fn tool_github_repos_list(
    st: &AppState,
    ctx: &GithubKeyContext,
    args: &Value,
) -> AppResult<Value> {
    if !ctx.allow_read_scope {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "CLIENT_SCOPE".into(),
            message: "Key lacks 'github.read' scope".into(),
            details: json!({"missing_scope": "github.read", "denied_tool": "github_repos_list"}),
        });
    }
    let requested_acct = args.get("account_id").and_then(Value::as_str).unwrap_or("").trim();
    let grant = resolve_grant(st, ctx, requested_acct).await?;
    if !grant.allow_read {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "CLIENT_SCOPE".into(),
            message: format!("Read access is disabled on GitHub account '{}'", grant.label),
            details: json!({"account_id": grant.account_id, "missing_scope": "github.read"}),
        });
    }

    let query_text = args.get("query").and_then(Value::as_str).unwrap_or("").trim();
    let owner_filter = args.get("owner").and_then(Value::as_str).unwrap_or("").trim();
    let org = args.get("org").and_then(Value::as_str).unwrap_or("").trim();
    let visibility = args.get("visibility").and_then(Value::as_str).unwrap_or("all").trim();
    if !matches!(visibility, "all" | "public" | "private") {
        return Err(bad("visibility must be 'all', 'public', or 'private'"));
    }
    let affiliation = args
        .get("affiliation")
        .and_then(Value::as_str)
        .unwrap_or("owner,collaborator,organization_member")
        .trim();
    let sort = args.get("sort").and_then(Value::as_str).unwrap_or("updated").trim();
    if !matches!(sort, "updated" | "pushed" | "created" | "full_name") {
        return Err(bad("sort must be 'updated', 'pushed', 'created', or 'full_name'"));
    }
    let per_page = args
        .get("per_page")
        .and_then(Value::as_u64)
        .unwrap_or(30)
        .clamp(1, 100);
    let page = args
        .get("page")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .clamp(1, 100);
    if !org.is_empty() && !valid_github_segment(org) {
        return Err(bad("Invalid org name"));
    }
    if !owner_filter.is_empty() && !valid_github_segment(owner_filter) {
        return Err(bad("Invalid owner name"));
    }

    let (token, effective_kind) = resolve_bearer_token(st, ctx, &grant).await?;

    let mut raw_repos: Vec<Value> = Vec::new();
    let mut rate_remaining = None;
    let max_fetch_pages = if !query_text.is_empty() || !owner_filter.is_empty() {
        3u64
    } else {
        1u64
    };
    let fetch_per_page = if max_fetch_pages > 1 { 100u64 } else { per_page };
    let start_page = if max_fetch_pages > 1 { 1u64 } else { page };

    for p in start_page..(start_page + max_fetch_pages) {
        let (endpoint, qparams): (String, Vec<(String, String)>) = if effective_kind == "github_app" {
            (
                "/installation/repositories".into(),
                vec![
                    ("per_page".into(), fetch_per_page.to_string()),
                    ("page".into(), p.to_string()),
                ],
            )
        } else if !org.is_empty() {
            (
                format!("/orgs/{org}/repos"),
                vec![
                    ("type".into(), if visibility == "all" { "all" } else { visibility }.into()),
                    ("sort".into(), sort.into()),
                    ("per_page".into(), fetch_per_page.to_string()),
                    ("page".into(), p.to_string()),
                ],
            )
        } else {
            (
                "/user/repos".into(),
                vec![
                    ("visibility".into(), visibility.into()),
                    ("affiliation".into(), affiliation.into()),
                    ("sort".into(), sort.into()),
                    ("per_page".into(), fetch_per_page.to_string()),
                    ("page".into(), p.to_string()),
                ],
            )
        };

        let resp = raw_github_request(HttpMethod::GET, &endpoint, &qparams, None, &token).await?;
        rate_remaining = resp.rate_limit_remaining;
        if !resp.ok {
            let (msg, details) = parse_github_error_message(&resp.body_raw, resp.status, &token);
            return Err(AppError::Structured {
                status: StatusCode::BAD_GATEWAY,
                code: "GITHUB_UPSTREAM_ERROR".into(),
                message: msg,
                details: json!({"upstream_status": resp.status, "upstream_error": details}),
            });
        }
        let val: Value = serde_json::from_slice(&resp.body_raw)
            .map_err(|_| AppError::Upstream("Invalid GitHub repos list JSON".into()))?;
        let batch = if effective_kind == "github_app" {
            val["repositories"].as_array().cloned().unwrap_or_default()
        } else {
            val.as_array().cloned().unwrap_or_default()
        };
        let batch_len = batch.len();
        raw_repos.extend(batch);
        if (batch_len as u64) < fetch_per_page {
            break;
        }
    }

    // Apply visibility, org/owner, allowlist, and keyword query filters
    let q_lower = query_text.to_ascii_lowercase();
    let mut filtered: Vec<Value> = raw_repos
        .into_iter()
        .filter(|r| {
            let is_priv = r["private"].as_bool().unwrap_or(false);
            if visibility == "private" && !is_priv {
                return false;
            }
            if visibility == "public" && is_priv {
                return false;
            }
            let r_owner = r["owner"]["login"].as_str().unwrap_or("");
            let r_name = r["name"].as_str().unwrap_or("");
            let r_full = r["full_name"].as_str().unwrap_or("");
            let r_desc = r["description"].as_str().unwrap_or("");
            if !org.is_empty() && !r_owner.eq_ignore_ascii_case(org) {
                return false;
            }
            if !owner_filter.is_empty() && !r_owner.eq_ignore_ascii_case(owner_filter) {
                return false;
            }
            if !repo_allowed(&grant.repo_allowlist, r_owner, r_name) {
                return false;
            }
            if !q_lower.is_empty() {
                let matched = r_name.to_ascii_lowercase().contains(&q_lower)
                    || r_full.to_ascii_lowercase().contains(&q_lower)
                    || r_desc.to_ascii_lowercase().contains(&q_lower);
                if !matched {
                    return false;
                }
            }
            true
        })
        .map(|r| compact_repo(&r, &token))
        .collect();

    // Direct repo lookup fallback when query looks like an exact repo name & owner is specified
    if filtered.is_empty() && !query_text.is_empty() {
        let lookup_pair = if let Some((o, r)) = query_text.split_once('/') {
            if valid_github_segment(o) && valid_github_segment(r) {
                Some((o.to_owned(), r.to_owned()))
            } else {
                None
            }
        } else if !owner_filter.is_empty() && valid_github_segment(query_text) {
            Some((owner_filter.to_owned(), query_text.to_owned()))
        } else if !org.is_empty() && valid_github_segment(query_text) {
            Some((org.to_owned(), query_text.to_owned()))
        } else if !grant.github_login.is_empty()
            && valid_github_segment(&grant.github_login)
            && valid_github_segment(query_text)
        {
            Some((grant.github_login.clone(), query_text.to_owned()))
        } else {
            None
        };
        if let Some((o, r)) = lookup_pair
            && repo_allowed(&grant.repo_allowlist, &o, &r)
        {
            let direct = raw_github_request(
                HttpMethod::GET,
                &format!("/repos/{o}/{r}"),
                &[],
                None,
                &token,
            )
            .await;
            if let Ok(resp) = direct
                && resp.ok
                && let Ok(v) = serde_json::from_slice::<Value>(&resp.body_raw)
            {
                let is_priv = v["private"].as_bool().unwrap_or(false);
                if (visibility == "all")
                    || (visibility == "private" && is_priv)
                    || (visibility == "public" && !is_priv)
                {
                    filtered.push(compact_repo(&v, &token));
                }
            }
        }
    }

    let total_matched = filtered.len();
    let has_more = filtered.len() > per_page as usize;
    if max_fetch_pages > 1 {
        let start = ((page - 1) * per_page) as usize;
        filtered = filtered
            .into_iter()
            .skip(start)
            .take(per_page as usize)
            .collect();
    }

    Ok(json!({
        "account_id": grant.account_id,
        "account_label": grant.label,
        "auth_kind": effective_kind,
        "repos": filtered,
        "total_returned": filtered.len(),
        "total_matched": total_matched,
        "page": page,
        "per_page": per_page,
        "has_more": has_more,
        "rate_limit_remaining": rate_remaining,
        "untrusted": true,
    }))
}

pub(super) async fn tool_github_repo_get(
    st: &AppState,
    ctx: &GithubKeyContext,
    args: &Value,
) -> AppResult<Value> {
    if !ctx.allow_read_scope {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "CLIENT_SCOPE".into(),
            message: "Key lacks 'github.read' scope".into(),
            details: json!({"missing_scope": "github.read", "denied_tool": "github_repo_get"}),
        });
    }
    let requested_acct = args.get("account_id").and_then(Value::as_str).unwrap_or("").trim();
    let grant = resolve_grant(st, ctx, requested_acct).await?;
    if !grant.allow_read {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "CLIENT_SCOPE".into(),
            message: format!("Read access is disabled on GitHub account '{}'", grant.label),
            details: json!({"account_id": grant.account_id, "missing_scope": "github.read"}),
        });
    }
    let (owner, repo) = parse_owner_repo(args)?;
    if !repo_allowed(&grant.repo_allowlist, &owner, &repo) {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "CLIENT_SCOPE".into(),
            message: format!("Repository '{owner}/{repo}' is outside this key's repo_allowlist"),
            details: json!({"account_id": grant.account_id, "repo": format!("{owner}/{repo}")}),
        });
    }

    let git_ref = args
        .get("ref")
        .or_else(|| args.get("branch"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if git_ref.len() > 200 || git_ref.chars().any(char::is_control) {
        return Err(bad("Invalid git ref / branch name"));
    }
    let file_path = args.get("path").and_then(Value::as_str).unwrap_or("").trim();
    let normalized_path = file_path.trim_start_matches('/');
    if normalized_path.contains("..") || normalized_path.chars().any(char::is_control) || normalized_path.len() > 512 {
        return Err(bad("Invalid repository path"));
    }

    let mut includes: std::collections::BTreeSet<String> = args
        .get("include")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_ascii_lowercase)
                .collect()
        })
        .unwrap_or_default();
    if includes.is_empty() {
        includes.insert("metadata".into());
    }
    if !file_path.is_empty() {
        includes.insert("contents".into());
    }
    for inc in &includes {
        if !matches!(inc.as_str(), "metadata" | "branches" | "commits" | "contents") {
            return Err(bad("include entries must be among metadata, branches, commits, contents"));
        }
    }
    let branches_limit = args
        .get("branches_limit")
        .and_then(Value::as_u64)
        .unwrap_or(20)
        .clamp(1, 50);
    let commits_limit = args
        .get("commits_limit")
        .and_then(Value::as_u64)
        .unwrap_or(10)
        .clamp(1, 30);

    let (token, effective_kind) = resolve_bearer_token(st, ctx, &grant).await?;

    let mut out = json!({
        "account_id": grant.account_id,
        "auth_kind": effective_kind,
        "owner": owner,
        "repo": repo,
        "full_name": format!("{owner}/{repo}"),
        "untrusted": true,
    });
    let mut rate_remaining = None;

    if includes.contains("metadata") {
        let resp = raw_github_request(
            HttpMethod::GET,
            &format!("/repos/{owner}/{repo}"),
            &[],
            None,
            &token,
        )
        .await?;
        rate_remaining = resp.rate_limit_remaining;
        if !resp.ok {
            let (msg, details) = parse_github_error_message(&resp.body_raw, resp.status, &token);
            return Err(AppError::Structured {
                status: if resp.status == 404 { StatusCode::NOT_FOUND } else { StatusCode::BAD_GATEWAY },
                code: if resp.status == 404 { "NOT_FOUND" } else { "GITHUB_UPSTREAM_ERROR" }.into(),
                message: msg,
                details: json!({"upstream_status": resp.status, "upstream_error": details}),
            });
        }
        let v: Value = serde_json::from_slice(&resp.body_raw)
            .map_err(|_| AppError::Upstream("Invalid GitHub repo metadata JSON".into()))?;
        let mut meta = compact_repo(&v, &token);
        meta["size_kb"] = v["size"].clone();
        meta["topics"] = v["topics"].clone();
        meta["fork"] = v["fork"].clone();
        meta["open_issues_count"] = v["open_issues_count"].clone();
        meta["created_at"] = v["created_at"].clone();
        out["metadata"] = meta;
    }

    if includes.contains("branches") {
        let resp = raw_github_request(
            HttpMethod::GET,
            &format!("/repos/{owner}/{repo}/branches"),
            &[("per_page".into(), branches_limit.to_string())],
            None,
            &token,
        )
        .await?;
        rate_remaining = resp.rate_limit_remaining.or(rate_remaining);
        if !resp.ok {
            let (msg, details) = parse_github_error_message(&resp.body_raw, resp.status, &token);
            return Err(AppError::Structured {
                status: StatusCode::BAD_GATEWAY,
                code: "GITHUB_UPSTREAM_ERROR".into(),
                message: msg,
                details: json!({"upstream_status": resp.status, "upstream_error": details}),
            });
        }
        let arr: Vec<Value> = serde_json::from_slice::<Value>(&resp.body_raw)
            .ok()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .map(|b| {
                json!({
                    "name": b["name"],
                    "sha": b["commit"]["sha"],
                    "protected": b["protected"].as_bool().unwrap_or(false),
                })
            })
            .collect();
        out["branches"] = json!(arr);
    }

    if includes.contains("commits") {
        let mut q = vec![("per_page".into(), commits_limit.to_string())];
        if !git_ref.is_empty() {
            q.push(("sha".into(), git_ref.to_owned()));
        }
        let resp = raw_github_request(
            HttpMethod::GET,
            &format!("/repos/{owner}/{repo}/commits"),
            &q,
            None,
            &token,
        )
        .await?;
        rate_remaining = resp.rate_limit_remaining.or(rate_remaining);
        if !resp.ok {
            let (msg, details) = parse_github_error_message(&resp.body_raw, resp.status, &token);
            return Err(AppError::Structured {
                status: StatusCode::BAD_GATEWAY,
                code: "GITHUB_UPSTREAM_ERROR".into(),
                message: msg,
                details: json!({"upstream_status": resp.status, "upstream_error": details}),
            });
        }
        let arr: Vec<Value> = serde_json::from_slice::<Value>(&resp.body_raw)
            .ok()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .map(|c| {
                let sha = c["sha"].as_str().unwrap_or("");
                let msg = c["commit"]["message"].as_str().unwrap_or("");
                let (clean_msg, _) = bound_utf8_bytes(&sanitize_str(msg, &token), 512);
                json!({
                    "sha": sha,
                    "short_sha": &sha[..sha.len().min(7)],
                    "message": clean_msg,
                    "author": c["commit"]["author"]["name"],
                    "author_login": c["author"]["login"],
                    "date": c["commit"]["author"]["date"],
                })
            })
            .collect();
        out["commits"] = json!(arr);
    }

    if includes.contains("contents") {
        let encoded_path = normalized_path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|seg| url::form_urlencoded::byte_serialize(seg.as_bytes()).collect::<String>())
            .collect::<Vec<_>>()
            .join("/");
        let endpoint = if encoded_path.is_empty() {
            format!("/repos/{owner}/{repo}/contents")
        } else {
            format!("/repos/{owner}/{repo}/contents/{encoded_path}")
        };
        let mut q = Vec::new();
        if !git_ref.is_empty() {
            q.push(("ref".into(), git_ref.to_owned()));
        }
        let resp = raw_github_request(HttpMethod::GET, &endpoint, &q, None, &token).await?;
        rate_remaining = resp.rate_limit_remaining.or(rate_remaining);
        if !resp.ok {
            let (msg, details) = parse_github_error_message(&resp.body_raw, resp.status, &token);
            return Err(AppError::Structured {
                status: if resp.status == 404 { StatusCode::NOT_FOUND } else { StatusCode::BAD_GATEWAY },
                code: if resp.status == 404 { "NOT_FOUND" } else { "GITHUB_UPSTREAM_ERROR" }.into(),
                message: msg,
                details: json!({"upstream_status": resp.status, "upstream_error": details}),
            });
        }
        let val: Value = serde_json::from_slice(&resp.body_raw)
            .map_err(|_| AppError::Upstream("Invalid GitHub contents JSON".into()))?;
        if let Some(entries) = val.as_array() {
            let items: Vec<Value> = entries
                .iter()
                .take(200)
                .map(|e| {
                    json!({
                        "name": e["name"],
                        "path": e["path"],
                        "type": e["type"],
                        "size": e["size"],
                        "sha": e["sha"],
                    })
                })
                .collect();
            out["contents"] = json!({
                "kind": "dir",
                "path": normalized_path,
                "entries": items,
                "truncated": entries.len() > 200,
            });
        } else {
            let mut decoded_text: Option<String> = None;
            let mut truncated = resp.truncated_read;
            if val["encoding"].as_str() == Some("base64")
                && let Some(b64) = val["content"].as_str()
            {
                let compact: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
                if let Ok(raw_bytes) = B64_STD.decode(compact.as_bytes()) {
                    let utf8 = String::from_utf8_lossy(&raw_bytes);
                    let clean = sanitize_str(&utf8, &token);
                    let (bounded, cut) = bound_utf8_bytes(&clean, MAX_RETURN_BYTES);
                    truncated = truncated || cut;
                    decoded_text = Some(bounded);
                }
            }
            out["contents"] = json!({
                "kind": val["type"].as_str().unwrap_or("file"),
                "name": val["name"],
                "path": val["path"],
                "sha": val["sha"],
                "size": val["size"],
                "text": decoded_text,
                "truncated": truncated,
            });
        }
    }

    out["rate_limit_remaining"] = json!(rate_remaining);
    Ok(out)
}

fn validate_github_api_path(raw: &str, is_write: bool) -> AppResult<(String, Option<(String, String)>)> {
    let p = raw.trim();
    if !p.starts_with('/')
        || p.len() > 512
        || p.contains("..")
        || p.contains("//")
        || p.contains('?')
        || p.contains('#')
        || p.contains('\\')
        || p.contains('@')
        || p.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad("Invalid GitHub API path (must start with '/', no query string, whitespace, or traversal)"));
    }
    // Block sensitive account-credential / SSH key / OAuth token management endpoints
    let pl = p.to_ascii_lowercase();
    for forbidden in [
        "/authorizations",
        "/applications",
        "/user/keys",
        "/user/gpg_keys",
        "/user/ssh_signing_keys",
        "/user/emails",
        "/user/migrations",
        "/app/installations",
    ] {
        if pl == forbidden || pl.starts_with(&format!("{forbidden}/")) {
            return Err(AppError::Structured {
                status: StatusCode::FORBIDDEN,
                code: "CLIENT_SCOPE".into(),
                message: format!("GitHub API path '{p}' is blocked by security policy"),
                details: json!({"reason": "forbidden_github_endpoint", "path": p}),
            });
        }
    }
    let allowed_prefix = p == "/user"
        || p == "/rate_limit"
        || p == "/meta"
        || p == "/markdown"
        || p == "/gists"
        || p.starts_with("/user/")
        || p.starts_with("/users/")
        || p.starts_with("/orgs/")
        || p.starts_with("/repos/")
        || p.starts_with("/search/")
        || p.starts_with("/installation/")
        || p.starts_with("/gists/");
    if !allowed_prefix {
        return Err(bad("GitHub API path is outside the allowlisted REST API prefixes"));
    }
    if is_write && (pl == "/user" || pl.starts_with("/user/")) {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "CLIENT_SCOPE".into(),
            message: "Mutating /user endpoints via github_api_call is not permitted".into(),
            details: json!({"reason": "forbidden_user_mutation", "path": p}),
        });
    }
    let repo_pair = if let Some(rest) = p.strip_prefix("/repos/") {
        let mut segs = rest.split('/');
        let o = segs.next().unwrap_or("");
        let r = segs.next().unwrap_or("");
        if !valid_github_segment(o) || !valid_github_segment(r) {
            return Err(bad("Invalid /repos/{owner}/{repo} path"));
        }
        Some((o.to_owned(), r.to_owned()))
    } else {
        None
    };
    Ok((p.to_owned(), repo_pair))
}

fn is_high_risk_github_delete(method: &HttpMethod, path: &str) -> bool {
    if *method != HttpMethod::DELETE {
        return false;
    }
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    // DELETE /repos/{owner}/{repo} (delete entire repository)
    if segs.len() == 3 && segs[0] == "repos" {
        return true;
    }
    // DELETE /repos/{o}/{r}/git/refs/... | branches/... | actions/secrets/... | hooks/... | keys/... | releases/...
    if segs.len() >= 4 && segs[0] == "repos" {
        return matches!(
            segs[3],
            "git" | "branches" | "actions" | "hooks" | "keys" | "releases" | "environments"
        );
    }
    true
}

pub(super) async fn tool_github_api_call(
    st: &AppState,
    ctx: &GithubKeyContext,
    args: &Value,
) -> AppResult<Value> {
    let method_str = args
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .trim()
        .to_ascii_uppercase();
    let method = match method_str.as_str() {
        "GET" => HttpMethod::GET,
        "HEAD" => HttpMethod::HEAD,
        "POST" => HttpMethod::POST,
        "PUT" => HttpMethod::PUT,
        "PATCH" => HttpMethod::PATCH,
        "DELETE" => HttpMethod::DELETE,
        _ => return Err(bad("method must be GET, HEAD, POST, PUT, PATCH, or DELETE")),
    };
    let is_write = !matches!(method, HttpMethod::GET | HttpMethod::HEAD);
    let is_delete = method == HttpMethod::DELETE;

    let raw_path = args.get("path").and_then(Value::as_str).unwrap_or("");
    let (path, repo_pair) = validate_github_api_path(raw_path, is_write)?;

    // Check key-level scope FIRST so read-only vs write isolation is explicit and immediate
    if is_write {
        if !ctx.allow_write_scope {
            return Err(AppError::Structured {
                status: StatusCode::FORBIDDEN,
                code: "CLIENT_SCOPE".into(),
                message: format!("GitHub {method_str} {path} requires 'github.write' scope"),
                details: json!({
                    "missing_scope": "github.write",
                    "denied_tool": "github_api_call",
                    "method": method_str,
                    "path": path
                }),
            });
        }
    } else if !ctx.allow_read_scope {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "CLIENT_SCOPE".into(),
            message: format!("GitHub {method_str} {path} requires 'github.read' scope"),
            details: json!({
                "missing_scope": "github.read",
                "denied_tool": "github_api_call",
                "method": method_str,
                "path": path
            }),
        });
    }

    let requested_acct = args.get("account_id").and_then(Value::as_str).unwrap_or("").trim();
    let grant = resolve_grant(st, ctx, requested_acct).await?;

    // Check account-level grant permissions
    if is_write && !grant.allow_write {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "CLIENT_SCOPE".into(),
            message: format!(
                "Write access is not granted on GitHub account '{}'",
                grant.label
            ),
            details: json!({
                "account_id": grant.account_id,
                "missing_scope": "github.write",
                "reason": "github_account_read_only"
            }),
        });
    }
    if !is_write && !grant.allow_read {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "CLIENT_SCOPE".into(),
            message: format!(
                "Read access is not granted on GitHub account '{}'",
                grant.label
            ),
            details: json!({
                "account_id": grant.account_id,
                "missing_scope": "github.read"
            }),
        });
    }

    // Enforce optional repo allowlist
    if !grant.repo_allowlist.is_empty() {
        if let Some((ref o, ref r)) = repo_pair {
            if !repo_allowed(&grant.repo_allowlist, o, r) {
                return Err(AppError::Structured {
                    status: StatusCode::FORBIDDEN,
                    code: "CLIENT_SCOPE".into(),
                    message: format!("Repository '{o}/{r}' is outside this key's repo_allowlist"),
                    details: json!({"account_id": grant.account_id, "repo": format!("{o}/{r}")}),
                });
            }
        } else if is_write {
            return Err(AppError::Structured {
                status: StatusCode::FORBIDDEN,
                code: "CLIENT_SCOPE".into(),
                message: "Non-repository GitHub mutations are blocked when repo_allowlist is active".into(),
                details: json!({"account_id": grant.account_id, "path": path}),
            });
        }
    }

    // Enforce delete guardrail policy
    let high_risk = is_high_risk_github_delete(&method, &path);
    if is_delete {
        match grant.allow_delete.as_str() {
            "deny" => {
                return Err(AppError::Structured {
                    status: StatusCode::FORBIDDEN,
                    code: "GUARDRAIL_DENIED".into(),
                    message: format!(
                        "DELETE {path} is denied by GitHub account '{}' delete guardrail policy",
                        grant.label
                    ),
                    details: json!({
                        "account_id": grant.account_id,
                        "guardrail": "delete_github",
                        "policy": "deny"
                    }),
                });
            }
            "approval" if high_risk => {
                return Err(AppError::Structured {
                    status: StatusCode::FORBIDDEN,
                    code: "APPROVAL_REQUIRED".into(),
                    message: format!(
                        "High-risk GitHub DELETE {path} requires explicit allow_delete='allow' authorization in OpsLink Access Center"
                    ),
                    details: json!({
                        "account_id": grant.account_id,
                        "guardrail": "delete_github",
                        "policy": "approval"
                    }),
                });
            }
            _ => {}
        }
    }

    // Parse query parameters cleanly
    let mut query_pairs: Vec<(String, String)> = Vec::new();
    if let Some(qobj) = args.get("query").and_then(Value::as_object) {
        if qobj.len() > 32 {
            return Err(bad("Too many query parameters (max 32)"));
        }
        for (k, v) in qobj {
            if k.is_empty() || k.len() > 64 || k.chars().any(char::is_control) {
                return Err(bad("Invalid query parameter name"));
            }
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                Value::Null => continue,
                _ => return Err(bad("Query values must be string, number, or boolean")),
            };
            if s.len() > 512 || s.chars().any(char::is_control) {
                return Err(bad("Invalid query parameter value"));
            }
            query_pairs.push((k.clone(), s));
        }
    }

    let body_opt = args.get("body").filter(|v| !v.is_null());
    if let Some(b) = body_opt
        && !matches!(b, Value::Object(_) | Value::Array(_))
    {
        return Err(bad("body must be a JSON object or array"));
    }

    let (token, effective_kind) = resolve_bearer_token(st, ctx, &grant).await?;
    if is_write && ctx.key_kind == "client" {
        crate::api::client_api::write_boundary(
            st,ctx.key_id.clone(),ctx.admission,"github_api_call","github.write",
        ).await?;
    }
    let resp = raw_github_request(method, &path, &query_pairs, body_opt, &token).await?;

    let original_bytes = resp.body_raw.len();
    let (body_val, truncated, returned_bytes) = if resp.body_raw.is_empty() {
        (Value::Null, resp.truncated_read, 0usize)
    } else if let Ok(parsed) = serde_json::from_slice::<Value>(&resp.body_raw) {
        let clean = sanitize_json(parsed, &token);
        let serialized = clean.to_string();
        if serialized.len() > MAX_RETURN_BYTES {
            let (bounded, _) = bound_utf8_bytes(&serialized, MAX_RETURN_BYTES);
            let len = bounded.len();
            (json!({"raw_truncated": bounded}), true, len)
        } else {
            let len = serialized.len();
            (clean, resp.truncated_read, len)
        }
    } else {
        let raw_txt = String::from_utf8_lossy(&resp.body_raw);
        let clean = sanitize_str(&raw_txt, &token);
        let (bounded, cut) = bound_utf8_bytes(&clean, MAX_RETURN_BYTES);
        let len = bounded.len();
        (Value::String(bounded), resp.truncated_read || cut, len)
    };

    if !resp.ok {
        return Err(AppError::Structured {
            status: if resp.status == 404 {
                StatusCode::NOT_FOUND
            } else if resp.status == 403 {
                StatusCode::FORBIDDEN
            } else if resp.status == 422 || resp.status == 400 {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::BAD_GATEWAY
            },
            code: "GITHUB_UPSTREAM_ERROR".into(),
            message: format!("GitHub API {method_str} {path} returned HTTP {}", resp.status),
            details: json!({
                "account_id": grant.account_id,
                "upstream_status": resp.status,
                "upstream_error": body_val,
            }),
        });
    }

    Ok(json!({
        "ok": true,
        "account_id": grant.account_id,
        "auth_kind": effective_kind,
        "method": method_str,
        "path": path,
        "http_status": resp.status,
        "body": body_val,
        "truncated": truncated,
        "original_bytes": original_bytes,
        "returned_bytes": returned_bytes,
        "rate_limit_remaining": resp.rate_limit_remaining,
        "untrusted": true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        extract::Query,
        http::{HeaderMap, Method, Request},
        response::IntoResponse,
        routing::any,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tower::ServiceExt;

    async fn http_json(
        app: &Router,
        method: Method,
        uri: &str,
        cookie: Option<&str>,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(c) = cookie {
            req = req.header("cookie", c);
        }
        if let Some(b) = bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        let body = match body {
            Some(v) => {
                req = req.header("content-type", "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 512 * 1024).await.unwrap();
        let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, val)
    }

    async fn setup_admin_session(st: &AppState) -> String {
        let raw_cookie = "test-admin-session-github-330";
        let hash = hash_session_token(raw_cookie);
        let epoch = st.vault.epoch().await.expect("vault unlocked");
        let now = chrono::Utc::now();
        let exp = (now + chrono::Duration::hours(2)).to_rfc3339();
        let now_s = now.to_rfc3339();
        st.db
            .with_conn(move |c| {
                c.execute_batch(
                    "INSERT OR IGNORE INTO users(username,role,password) VALUES('admin','admin','$argon2id$v=19$m=19456,t=2,p=1$stub$stub');
                     INSERT OR IGNORE INTO ws_members(ws,username,role,group_ids) VALUES('personal','admin','owner','[]');",
                )?;
                c.execute(
                    "INSERT OR REPLACE INTO sessions(token_hash,created_at,expires_at,last_seen_at) VALUES(?,?,?,?)",
                    params![hash, now_s, exp, now_s],
                )?;
                c.execute(
                    "INSERT OR REPLACE INTO identities(token,username,grant_epoch) VALUES(?,?,?)",
                    params![hash, "admin", epoch],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        format!("aegis_session={raw_cookie}")
    }

    fn assert_strict_jsonrpc_mcp(val: &Value, headers: &HeaderMap, expect_error_tool: bool) {
        let obj = val.as_object().expect("JSON-RPC object");
        for key in obj.keys() {
            assert!(
                matches!(key.as_str(), "jsonrpc" | "id" | "result" | "error"),
                "Unexpected top-level JSON-RPC key: {key}"
            );
        }
        assert!(obj.get("request_id").is_none(), "Top-level request_id forbidden on MCP");
        let hdr_rid = headers
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .expect("X-Request-Id header");
        if let Some(res) = obj.get("result").and_then(Value::as_object) {
            assert!(res.get("request_id").is_none(), "result.request_id forbidden on MCP");
            if expect_error_tool {
                assert_eq!(res.get("isError"), Some(&json!(true)));
                assert_eq!(
                    res["structuredContent"]["error"]["request_id"].as_str(),
                    Some(hdr_rid)
                );
            }
        }
    }

    async fn spawn_mock_github_server(
        expected_token: Arc<std::sync::RwLock<String>>,
        write_hits: Arc<AtomicUsize>,
    ) -> String {
        let app = Router::new().fallback(any(
            move |method: Method,
                  uri: axum::http::Uri,
                  headers: HeaderMap,
                  Query(q): Query<std::collections::HashMap<String, String>>| {
                let expected = expected_token.clone();
                let hits = write_hits.clone();
                async move {
                    let cur_tok = expected.read().unwrap().clone();
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != format!("Bearer {cur_tok}") {
                        return (
                            StatusCode::UNAUTHORIZED,
                            [("x-ratelimit-remaining", "4999")],
                            Json(json!({"message": format!("Bad credentials for {cur_tok}")})),
                        )
                            .into_response();
                    }
                    let path = uri.path();
                    if method != Method::GET && method != Method::HEAD {
                        hits.fetch_add(1, Ordering::SeqCst);
                    }
                    let resp_headers = [
                        ("x-oauth-scopes", "repo, read:org"),
                        ("x-ratelimit-remaining", "4980"),
                        ("x-ratelimit-limit", "5000"),
                    ];
                    match (method.as_str(), path) {
                        ("GET", "/user") => (
                            StatusCode::OK,
                            resp_headers,
                            Json(json!({"id": 42, "login": "kiran-test", "type": "User"})),
                        )
                            .into_response(),
                        ("GET", "/user/orgs") => (
                            StatusCode::OK,
                            resp_headers,
                            Json(json!([{"login": "acme-org"}])),
                        )
                            .into_response(),
                        ("GET", "/user/repos") => {
                            let repos = json!([
                                {
                                    "id": 1001,
                                    "name": "ix-web",
                                    "full_name": "kiran-test/ix-web",
                                    "owner": {"login": "kiran-test", "type": "User"},
                                    "private": true,
                                    "visibility": "private",
                                    "default_branch": "main",
                                    "description": "Private ix-web service",
                                    "html_url": "https://github.com/kiran-test/ix-web",
                                    "language": "TypeScript",
                                    "archived": false,
                                    "disabled": false,
                                    "permissions": {"admin": true, "push": true, "pull": true},
                                    "pushed_at": "2026-12-20T00:00:00Z",
                                    "updated_at": "2026-12-20T00:00:00Z"
                                },
                                {
                                    "id": 1002,
                                    "name": "other-repo",
                                    "full_name": "acme-org/other-repo",
                                    "owner": {"login": "acme-org", "type": "Organization"},
                                    "private": true,
                                    "visibility": "private",
                                    "default_branch": "main",
                                    "description": "Org private repo",
                                    "html_url": "https://github.com/acme-org/other-repo",
                                    "language": "Rust",
                                    "archived": false,
                                    "disabled": false
                                }
                            ]);
                            let _ = q;
                            (StatusCode::OK, resp_headers, Json(repos)).into_response()
                        }
                        ("GET", "/repos/kiran-test/ix-web") => (
                            StatusCode::OK,
                            resp_headers,
                            Json(json!({
                                "id": 1001,
                                "name": "ix-web",
                                "full_name": "kiran-test/ix-web",
                                "owner": {"login": "kiran-test", "type": "User"},
                                "private": true,
                                "visibility": "private",
                                "default_branch": "main",
                                "description": format!("Private repo (leaked token echo: {cur_tok})"),
                                "html_url": "https://github.com/kiran-test/ix-web",
                                "language": "TypeScript",
                                "size": 512,
                                "topics": ["web", "private"],
                                "fork": false,
                                "open_issues_count": 1,
                                "created_at": "2025-01-01T00:00:00Z",
                                "pushed_at": "2026-12-20T00:00:00Z",
                                "updated_at": "2026-12-20T00:00:00Z"
                            })),
                        )
                            .into_response(),
                        ("GET", "/repos/kiran-test/ix-web/branches") => (
                            StatusCode::OK,
                            resp_headers,
                            Json(json!([{"name": "main", "commit": {"sha": "abc1234567890"}, "protected": true}])),
                        )
                            .into_response(),
                        ("GET", "/repos/kiran-test/ix-web/commits") => (
                            StatusCode::OK,
                            resp_headers,
                            Json(json!([{
                                "sha": "abc1234567890def",
                                "commit": {
                                    "message": format!("feat: ix-web update token={cur_tok}"),
                                    "author": {"name": "Kiran", "date": "2026-12-20T00:00:00Z"}
                                },
                                "author": {"login": "kiran-test"}
                            }])),
                        )
                            .into_response(),
                        ("GET", "/repos/kiran-test/ix-web/contents/README.md") => (
                            StatusCode::OK,
                            resp_headers,
                            Json(json!({
                                "type": "file",
                                "name": "README.md",
                                "path": "README.md",
                                "sha": "deadbeef",
                                "size": 18,
                                "encoding": "base64",
                                "content": B64_STD.encode(b"# ix-web private\n")
                            })),
                        )
                            .into_response(),
                        ("POST", "/repos/kiran-test/ix-web/issues") => (
                            StatusCode::CREATED,
                            resp_headers,
                            Json(json!({"id": 77, "number": 7, "title": "Created issue"})),
                        )
                            .into_response(),
                        _ => (
                            StatusCode::NOT_FOUND,
                            resp_headers,
                            Json(json!({"message": "Not Found"})),
                        )
                            .into_response(),
                    }
                }
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn github_e2e_accounts_discovery_rw_isolation_unattended_lock_restart_and_reseal()
    -> AppResult<()> {
        let pat_v1 = "github_pat_11TESTAAA00000000000000_SecretTokenVersionOne1234567890";
        let pat_v2 = "github_pat_11TESTBBB00000000000000_SecretTokenVersionTwo9876543210";
        let expected_tok = Arc::new(std::sync::RwLock::new(pat_v1.to_owned()));
        let write_hits = Arc::new(AtomicUsize::new(0));
        let mock_url = spawn_mock_github_server(expected_tok.clone(), write_hits.clone()).await;
        let _gh_guard = lock_test_github_api_base(mock_url).await;

        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let db_path = data_dir.join("opslink.db");
        let key_file = dir.path().join("unattended.key");
        let raw_secret: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5));
        std::fs::write(&key_file, raw_secret).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let _key_guard = crate::security::unattended::lock_test_key_file(key_file.clone()).await;

        let mut cfg = crate::config::Config::from_env();
        cfg.data_dir = data_dir.clone();
        let db = Database::open(&db_path)?;
        let st = AppState::new(cfg.clone(), db.clone());
        st.vault
            .setup(&db, Zeroizing::new("passphrase-github-330".into()))
            .await?;
        let cookie = setup_admin_session(&st).await;

        // Seed a GitHub SSO link to verify strict separation from repo access
        st.db
            .with_conn(|c| {
                c.execute(
                    "INSERT INTO sso_links(provider,subject,username,created) VALUES('github','sub-hash-1','admin',unixepoch())",
                    [],
                )?;
                Ok(())
            })
            .await?;

        let app = crate::build_router(st.clone());

        // 1. Bind & verify GitHub account via unified /api/v1/github/accounts
        let (st_add, _, add_val) = http_json(
            &app,
            Method::POST,
            "/api/v1/github/accounts",
            Some(&cookie),
            None,
            Some(json!({"label": "Kiran GitHub", "token": pat_v1, "verify": true})),
        )
        .await;
        assert_eq!(st_add, StatusCode::OK, "add github account: {add_val}");
        let gh_id = add_val["account_id"].as_str().unwrap().to_owned();
        assert_eq!(add_val["verification"]["verified"], json!(true));
        assert_eq!(add_val["verification"]["github_login"], json!("kiran-test"));
        assert_eq!(add_val["verification"]["private_repos_access"], json!(true));
        assert_eq!(add_val["verification"]["orgs"], json!(["acme-org"]));

        // Verify GET /api/v1/github/accounts distinguishes SSO vs Repo Access & never leaks PAT
        let (st_list, _, list_val) = http_json(
            &app,
            Method::GET,
            "/api/v1/github/accounts",
            Some(&cookie),
            None,
            None,
        )
        .await;
        assert_eq!(st_list, StatusCode::OK);
        assert_eq!(list_val["sso"]["purpose"], json!("signin_only"));
        assert_eq!(list_val["sso"]["grants_repo_access"], json!(false));
        assert_eq!(list_val["accounts"].as_array().unwrap().len(), 1);
        assert_eq!(list_val["accounts"][0]["purpose"], json!("repo_access"));
        assert!(!list_val.to_string().contains(pat_v1), "PAT must never appear in account list");

        // 2. Create two keys via Access Center:
        //    (a) unattended read-only GitHub key (with repo_allowlist on kiran-test/ix-web)
        //    (b) manual read/write (delete protected) GitHub key
        let (st_ro, _, ro_val) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/keys",
            Some(&cookie),
            None,
            Some(json!({
                "name": "GH Unattended RO",
                "workspace_id": "personal",
                "days": 30,
                "run_mode": "unattended",
                "github_grants": [{
                    "account_id": gh_id,
                    "permission_preset": "read",
                    "repo_allowlist": ["kiran-test/ix-web"]
                }]
            })),
        )
        .await;
        assert_eq!(st_ro, StatusCode::OK, "create unattended RO key: {ro_val}");
        assert_eq!(ro_val["github_grants_count"], json!(1));
        let ro_id = ro_val["id"].as_str().unwrap().to_owned();
        let ro_token = ro_val["token"].as_str().unwrap().to_owned();

        let (st_rw, _, rw_val) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/keys",
            Some(&cookie),
            None,
            Some(json!({
                "name": "GH Manual RW",
                "workspace_id": "personal",
                "days": 30,
                "run_mode": "manual",
                "github_grants": [{
                    "account_id": gh_id,
                    "permission_preset": "delete_approval"
                }]
            })),
        )
        .await;
        assert_eq!(st_rw, StatusCode::OK, "create manual RW key: {rw_val}");
        let rw_token = rw_val["token"].as_str().unwrap().to_owned();

        // 3. Verify cross-client discovery (REST, MCP, OpenAI, Gemini) immediately includes all 4 tools
        let (st_tools, _, tools_val) = http_json(
            &app,
            Method::GET,
            "/api/v1/client/tools",
            None,
            Some(&ro_token),
            None,
        )
        .await;
        assert_eq!(st_tools, StatusCode::OK);
        let names: Vec<&str> = tools_val["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected_tool in [
            "github_accounts_list",
            "github_repos_list",
            "github_repo_get",
            "github_api_call",
        ] {
            assert!(names.contains(&expected_tool), "missing {expected_tool} in {names:?}");
        }
        let api_tool_ro = tools_val["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "github_api_call")
            .unwrap();
        assert_eq!(api_tool_ro["_meta"]["scope"], json!("github.read"));
        assert_eq!(api_tool_ro["annotations"]["readOnlyHint"], json!(true));

        let (st_mcp_list, hdr_mcp_list, mcp_list_val) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(&ro_token),
            Some(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})),
        )
        .await;
        assert_eq!(st_mcp_list, StatusCode::OK);
        assert_strict_jsonrpc_mcp(&mcp_list_val, &hdr_mcp_list, false);
        assert_eq!(mcp_list_val["result"]["tools"].as_array().unwrap().len(), 4);

        let (st_oai, _, oai_val) = http_json(
            &app,
            Method::GET,
            "/api/v1/client/openai",
            None,
            Some(&ro_token),
            None,
        )
        .await;
        assert_eq!(st_oai, StatusCode::OK);
        assert_eq!(oai_val["tools"].as_array().unwrap().len(), 4);

        let (st_gem, _, gem_val) = http_json(
            &app,
            Method::GET,
            "/api/v1/client/gemini",
            None,
            Some(&ro_token),
            None,
        )
        .await;
        assert_eq!(st_gem, StatusCode::OK);
        assert_eq!(
            gem_val["tools"][0]["functionDeclarations"].as_array().unwrap().len(),
            4
        );

        // 4. Execute all 4 tools via MCP & REST while verifying redaction and repo_allowlist
        let (st_repos, _, repos_val) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/tools/github_repos_list",
            None,
            Some(&ro_token),
            Some(json!({"query": "ix-web", "visibility": "private"})),
        )
        .await;
        assert_eq!(st_repos, StatusCode::OK, "repos list: {repos_val}");
        let repos_arr = repos_val["repos"].as_array().unwrap();
        assert_eq!(repos_arr.len(), 1);
        assert_eq!(repos_arr[0]["full_name"], json!("kiran-test/ix-web"));
        assert_eq!(repos_arr[0]["private"], json!(true));

        let (st_get, hdr_get, get_val) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(&ro_token),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "github_repo_get",
                    "arguments": {
                        "owner": "kiran-test",
                        "repo": "ix-web",
                        "include": ["metadata", "branches", "commits", "contents"],
                        "path": "README.md"
                    }
                }
            })),
        )
        .await;
        assert_eq!(st_get, StatusCode::OK);
        assert_strict_jsonrpc_mcp(&get_val, &hdr_get, false);
        let sc = &get_val["result"]["structuredContent"];
        assert_eq!(sc["metadata"]["private"], json!(true));
        assert_eq!(sc["branches"][0]["name"], json!("main"));
        assert_eq!(sc["contents"]["text"], json!("# ix-web private\n"));
        // Verify upstream PAT is strictly redacted even when echoed by upstream
        assert!(
            !get_val.to_string().contains(pat_v1),
            "Upstream PAT leaked into github_repo_get response!"
        );

        // Repo allowlist blocks acme-org/other-repo on RO key
        let (st_other, _, other_val) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/tools/github_repo_get",
            None,
            Some(&ro_token),
            Some(json!({"owner": "acme-org", "repo": "other-repo"})),
        )
        .await;
        assert_eq!(st_other, StatusCode::FORBIDDEN);
        assert_eq!(other_val["code"], json!("CLIENT_SCOPE"));

        // 5. Verify strict read/write isolation: RO key cannot POST/DELETE and NEVER hits upstream
        let hits_before = write_hits.load(Ordering::SeqCst);
        let (st_ro_write, hdr_ro_write, ro_write_val) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(&ro_token),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "github_api_call",
                    "arguments": {
                        "method": "POST",
                        "path": "/repos/kiran-test/ix-web/issues",
                        "body": {"title": "blocked"}
                    }
                }
            })),
        )
        .await;
        assert_eq!(st_ro_write, StatusCode::OK);
        assert_strict_jsonrpc_mcp(&ro_write_val, &hdr_ro_write, true);
        assert_eq!(
            ro_write_val["result"]["structuredContent"]["error"]["code"],
            json!("CLIENT_SCOPE")
        );
        assert_eq!(
            ro_write_val["result"]["structuredContent"]["error"]["missing_scope"],
            json!("github.write")
        );
        assert_eq!(write_hits.load(Ordering::SeqCst), hits_before, "RO write must never hit GitHub");

        // RW key CAN POST an issue, but DELETE /repos/kiran-test/ix-web is blocked by delete_approval guardrail
        let (st_rw_post, _, rw_post_val) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/tools/github_api_call",
            None,
            Some(&rw_token),
            Some(json!({
                "method": "POST",
                "path": "/repos/kiran-test/ix-web/issues",
                "body": {"title": "authorized write"}
            })),
        )
        .await;
        assert_eq!(st_rw_post, StatusCode::OK, "RW POST failed: {rw_post_val}");
        assert_eq!(rw_post_val["http_status"], json!(201));

        let (st_rw_del, _, rw_del_val) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/tools/github_api_call",
            None,
            Some(&rw_token),
            Some(json!({"method": "DELETE", "path": "/repos/kiran-test/ix-web"})),
        )
        .await;
        assert_eq!(st_rw_del, StatusCode::FORBIDDEN);
        assert_eq!(rw_del_val["code"], json!("APPROVAL_REQUIRED"));

        // Sensitive endpoints like /user/keys are always blocked
        let (st_sens, _, sens_val) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/tools/github_api_call",
            None,
            Some(&rw_token),
            Some(json!({"method": "GET", "path": "/user/keys"})),
        )
        .await;
        assert_eq!(st_sens, StatusCode::FORBIDDEN);
        assert_eq!(sens_val["code"], json!("CLIENT_SCOPE"));

        // 6. Simulate browser logout + vault lock + service restart (fresh AppState, locked vault!)
        st.vault.lock().await;
        let restarted_db = Database::open(&db_path)?;
        let restarted_st = AppState::new(cfg.clone(), restarted_db);
        assert!(!restarted_st.vault.is_unlocked().await);
        let restarted_app = crate::build_router(restarted_st.clone());

        // Unattended key STILL works after lock + restart!
        let (st_unatt_locked, _, unatt_locked_val) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/tools/github_api_call",
            None,
            Some(&ro_token),
            Some(json!({"method": "GET", "path": "/repos/kiran-test/ix-web"})),
        )
        .await;
        assert_eq!(
            st_unatt_locked,
            StatusCode::OK,
            "unattended key must work after lock+restart: {unatt_locked_val}"
        );
        assert_eq!(unatt_locked_val["body"]["full_name"], json!("kiran-test/ix-web"));
        assert!(!unatt_locked_val.to_string().contains(pat_v1));

        // Manual key MUST return 423 VAULT_LOCKED after lock + restart
        let (st_man_locked, _, man_locked_val) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/tools/github_repos_list",
            None,
            Some(&rw_token),
            Some(json!({})),
        )
        .await;
        assert_eq!(st_man_locked, StatusCode::LOCKED);
        assert_eq!(man_locked_val["code"], json!("VAULT_LOCKED"));

        // 7. Unlock vault, rotate PAT -> SQLite trigger invalidates old sealed grant -> re-seal -> lock -> works with v2!
        restarted_st
            .vault
            .verify_and_unlock(&restarted_st.db, Zeroizing::new("passphrase-github-330".into()))
            .await?;
        let cookie2 = setup_admin_session(&restarted_st).await;
        *expected_tok.write().unwrap() = pat_v2.to_owned();

        let (st_rot, _, rot_val) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/github/accounts",
            Some(&cookie2),
            None,
            Some(json!({"id": gh_id, "version": 1, "label": "Kiran GitHub", "token": pat_v2, "verify": true})),
        )
        .await;
        assert_eq!(st_rot, StatusCode::OK, "rotate PAT: {rot_val}");
        assert_eq!(rot_val["affected_unattended_keys"].as_array().unwrap().len(), 1);

        // Lock before re-seal -> unattended key MUST be blocked (no stale secret!)
        restarted_st.vault.lock().await;
        let (st_stale_lock, _, stale_lock_val) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/tools/github_repos_list",
            None,
            Some(&ro_token),
            Some(json!({})),
        )
        .await;
        assert_eq!(st_stale_lock, StatusCode::LOCKED, "stale grant must lock: {stale_lock_val}");

        // Unlock, re-seal via /access-center/github-reseal, lock again -> unattended key works with pat_v2!
        restarted_st
            .vault
            .verify_and_unlock(&restarted_st.db, Zeroizing::new("passphrase-github-330".into()))
            .await?;
        let cookie3 = setup_admin_session(&restarted_st).await;
        let (st_reseal, _, reseal_val) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/access-center/github-reseal",
            Some(&cookie3),
            None,
            Some(json!({"account_id": gh_id})),
        )
        .await;
        assert_eq!(st_reseal, StatusCode::OK, "reseal: {reseal_val}");
        assert_eq!(reseal_val["resealed"], json!(1));

        restarted_st.vault.lock().await;
        let (st_after_reseal, _, after_reseal_val) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/tools/github_repos_list",
            None,
            Some(&ro_token),
            Some(json!({"query": "ix-web"})),
        )
        .await;
        assert_eq!(st_after_reseal, StatusCode::OK, "after reseal locked: {after_reseal_val}");
        assert_eq!(after_reseal_val["repos"][0]["name"], json!("ix-web"));
        assert!(!after_reseal_val.to_string().contains(pat_v2));

        // 8. Instant permission reflection & Dry-Run accuracy check
        restarted_st
            .vault
            .verify_and_unlock(&restarted_st.db, Zeroizing::new("passphrase-github-330".into()))
            .await?;
        let cookie4 = setup_admin_session(&restarted_st).await;
        let (st_dry_ro, _, dry_ro) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/access-center/dry-run",
            Some(&cookie4),
            None,
            Some(json!({
                "key_kind": "client",
                "key_id": ro_id,
                "simulate_vault_locked": true,
                "tool": "github_api_call",
                "account_id": gh_id,
                "arguments": {"method": "POST", "path": "/repos/kiran-test/ix-web/issues"}
            })),
        )
        .await;
        assert_eq!(st_dry_ro, StatusCode::OK);
        assert_eq!(dry_ro["decision"], json!("deny"));
        assert_eq!(dry_ro["missing_scope"], json!("github.write"));

        let (st_dry_ok, _, dry_ok) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/access-center/dry-run",
            Some(&cookie4),
            None,
            Some(json!({
                "key_kind": "client",
                "key_id": ro_id,
                "simulate_vault_locked": true,
                "tool": "github_repo_get",
                "account_id": gh_id
            })),
        )
        .await;
        assert_eq!(st_dry_ok, StatusCode::OK);
        assert_eq!(dry_ok["decision"], json!("allow"));

        Ok(())
    }

    async fn spawn_mock_github_app_server(
        minted_token: String,
        write_hits: Arc<AtomicUsize>,
    ) -> String {
        let app = Router::new().fallback(any(
            move |method: Method, uri: axum::http::Uri, headers: HeaderMap| {
                let tok = minted_token.clone();
                let hits = write_hits.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let path = uri.path();
                    let resp_headers = [
                        ("x-ratelimit-remaining", "4990"),
                        ("x-ratelimit-limit", "5000"),
                    ];
                    if method == Method::POST && path == "/app/installations/67890/access_tokens" {
                        // Validate RS256 JWT header.payload.sig structure
                        let jwt = auth.strip_prefix("Bearer ").unwrap_or("");
                        if jwt.split('.').count() != 3 {
                            return (
                                StatusCode::UNAUTHORIZED,
                                resp_headers,
                                Json(json!({"message": "Invalid App JWT"})),
                            )
                                .into_response();
                        }
                        return (
                            StatusCode::CREATED,
                            resp_headers,
                            Json(json!({
                                "token": tok,
                                "expires_at": "2099-01-01T00:00:00Z",
                                "permissions": {"contents": "write", "issues": "write", "metadata": "read"},
                                "repository_selection": "selected"
                            })),
                        )
                            .into_response();
                    }
                    if auth != format!("Bearer {tok}") {
                        return (
                            StatusCode::UNAUTHORIZED,
                            resp_headers,
                            Json(json!({"message": format!("Bad installation token: {tok}")})),
                        )
                            .into_response();
                    }
                    if method != Method::GET && method != Method::HEAD {
                        hits.fetch_add(1, Ordering::SeqCst);
                    }
                    match (method.as_str(), path) {
                        ("GET", "/installation/repositories") => (
                            StatusCode::OK,
                            resp_headers,
                            Json(json!({
                                "total_count": 1,
                                "repositories": [{
                                    "id": 2001,
                                    "name": "ix-web",
                                    "full_name": "utoptop/ix-web",
                                    "owner": {"login": "utoptop", "type": "User"},
                                    "private": true,
                                    "visibility": "private",
                                    "default_branch": "main",
                                    "description": "Private ix-web via GitHub App",
                                    "html_url": "https://github.com/utoptop/ix-web",
                                    "language": "TypeScript",
                                    "archived": false,
                                    "disabled": false,
                                    "pushed_at": "2026-12-22T00:00:00Z",
                                    "updated_at": "2026-12-22T00:00:00Z"
                                }]
                            })),
                        )
                            .into_response(),
                        ("GET", "/repos/utoptop/ix-web") => (
                            StatusCode::OK,
                            resp_headers,
                            Json(json!({
                                "id": 2001,
                                "name": "ix-web",
                                "full_name": "utoptop/ix-web",
                                "owner": {"login": "utoptop", "type": "User"},
                                "private": true,
                                "visibility": "private",
                                "default_branch": "main",
                                "description": format!("Private ix-web (echo {tok})"),
                                "html_url": "https://github.com/utoptop/ix-web",
                                "language": "TypeScript",
                                "size": 1024,
                                "topics": ["ix-web"],
                                "fork": false,
                                "open_issues_count": 0,
                                "created_at": "2025-06-01T00:00:00Z",
                                "pushed_at": "2026-12-22T00:00:00Z",
                                "updated_at": "2026-12-22T00:00:00Z"
                            })),
                        )
                            .into_response(),
                        ("GET", "/repos/utoptop/ix-web/branches") => (
                            StatusCode::OK,
                            resp_headers,
                            Json(json!([{"name": "main", "commit": {"sha": "f00ba41234567890"}, "protected": true}])),
                        )
                            .into_response(),
                        ("GET", "/repos/utoptop/ix-web/commits") => (
                            StatusCode::OK,
                            resp_headers,
                            Json(json!([{
                                "sha": "f00ba41234567890abcd",
                                "commit": {
                                    "message": "chore: deploy ix-web",
                                    "author": {"name": "Kiran", "date": "2026-12-22T10:00:00Z"}
                                },
                                "author": {"login": "utoptop"}
                            }])),
                        )
                            .into_response(),
                        ("GET", "/repos/utoptop/ix-web/contents/package.json") => (
                            StatusCode::OK,
                            resp_headers,
                            Json(json!({
                                "type": "file",
                                "name": "package.json",
                                "path": "package.json",
                                "sha": "cafe1234",
                                "size": 21,
                                "encoding": "base64",
                                "content": B64_STD.encode(b"{\"name\":\"ix-web\"}\n")
                            })),
                        )
                            .into_response(),
                        ("POST", "/repos/utoptop/ix-web/issues") => (
                            StatusCode::CREATED,
                            resp_headers,
                            Json(json!({"id": 901, "number": 12, "title": "App write ok"})),
                        )
                            .into_response(),
                        _ => (
                            StatusCode::NOT_FOUND,
                            resp_headers,
                            Json(json!({"message": "Not Found"})),
                        )
                            .into_response(),
                    }
                }
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn github_app_old_db_v26_upgrade_existing_key_unattended_rw_and_revoke() -> AppResult<()> {
        let rsa_out = std::process::Command::new("openssl")
            .args(["genrsa", "2048"])
            .output()
            .expect("openssl genrsa available");
        assert!(rsa_out.status.success());
        let app_pem = String::from_utf8(rsa_out.stdout).unwrap();
        let minted_tok = "ghs_AppInstallTokenSecretValue1234567890abcdef".to_owned();
        let write_hits = Arc::new(AtomicUsize::new(0));
        let mock_url = spawn_mock_github_app_server(minted_tok.clone(), write_hits.clone()).await;
        let _gh_guard = lock_test_github_api_base(mock_url).await;

        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let db_path = data_dir.join("opslink.db");
        let key_file = dir.path().join("unattended.key");
        let raw_secret: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(3));
        std::fs::write(&key_file, raw_secret).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let _key_guard = crate::security::unattended::lock_test_key_file(key_file.clone()).await;

        // 1. Seed a genuine OLD v26 database (pre-3.3.0: no github_account_meta, no access_key_github_grants, no app_settings)
        let mut cfg = crate::config::Config::from_env();
        cfg.data_dir = data_dir.clone();
        let legacy_olk = "olk_existingkey33000000000000000000000000000000";
        assert_eq!(legacy_olk.len(), 47);
        let legacy_digest = hash_session_token(legacy_olk);
        let gh_app_key_id = "app-12345-67890-aabbccdd";
        {
            let old_db = Database::open_at_version(&db_path, 26)?;
            let old_st = AppState::new(cfg.clone(), old_db.clone());
            old_st
                .vault
                .setup(&old_db, Zeroizing::new("legacy-passphrase-331".into()))
                .await?;
            let enc_host_pw = old_st.vault.encrypt(b"host:h-prod:password", "ssh-pw-prod").await?;
            let cf_aad = json!(["opslink-cloud-v1","personal","cf-prod","default","cloudflare","",[],null]).to_string();
            let cf_enc = old_st
                .vault
                .encrypt(cf_aad.as_bytes(), &json!({"token":"cf-secret-prod-999999"}).to_string())
                .await?;
            let reg_json = json!({
                "app_id": "12345",
                "slug": "opslink-prod-app",
                "client_id": "Iv23liTestClientId",
                "client_secret": "test-client-secret-xyz",
                "private_key": app_pem,
            })
            .to_string();
            let reg_cipher = old_st
                .vault
                .encrypt(b"opslink:github-app:registration:v1", &reg_json)
                .await?;
            let inst_cipher = old_st
                .vault
                .encrypt(
                    key_aad(gh_app_key_id).as_bytes(),
                    &json!({"app_id": "12345", "installation": 67890}).to_string(),
                )
                .await?;

            let digest_seed = legacy_digest.clone();
            old_db
                .with_conn(move |c| {
                    c.execute_batch(
                        "INSERT OR IGNORE INTO users(username,role,password) VALUES('admin','admin','$argon2id$v=19$m=19456,t=2,p=1$stub$stub');
                         INSERT OR IGNORE INTO ws_members(ws,username,role,group_ids) VALUES('personal','admin','owner','[]');",
                    )?;
                    c.execute(
                        "INSERT INTO settings(key, value) VALUES('legacy.flag', 'keep-me')",
                        [],
                    )?;
                    c.execute(
                        "INSERT INTO ai_settings(id, encrypted_global_proxy_url, updated_at) VALUES(1, NULL, '2026-01-01T00:00:00Z')",
                        [],
                    )?;
                    c.execute(
                        "INSERT INTO hosts(id,name,hostname,port,username,auth_type,encrypted_password,tags,notes,created_at,updated_at) \
                         VALUES('h-prod','Prod Host','10.10.0.1',22,'root','password',?,'[\"prod\"]','','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                        [enc_host_pw],
                    )?;
                    c.execute(
                        "INSERT INTO known_hosts(hostname,port,algorithm,fingerprint,first_seen_at,last_seen_at) \
                         VALUES('10.10.0.1',22,'ssh-ed25519','SHA256:prodHostVerifiedFingerprint12345','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                        [],
                    )?;
                    c.execute(
                        "INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,encrypted,enabled,status) \
                         VALUES('personal','cf-prod','default','Prod CF','cloudflare','',?,1,'synced')",
                        [cf_enc],
                    )?;
                    c.execute(
                        "INSERT INTO github_registration(id, secret) VALUES(1, ?)",
                        [reg_cipher],
                    )?;
                    c.execute(
                        "INSERT INTO project_keys(id, kind, label, ciphertext, verified) \
                         VALUES(?, 'github', 'GitHub App · @utoptop', ?, unixepoch())",
                        params![gh_app_key_id, inst_cipher],
                    )?;
                    c.execute(
                        "INSERT INTO client_keys(id,owner,name,digest,hint,scopes,direct,expires) \
                         VALUES('k-existing','admin','Existing AI Key',?,'olk_exist00','[\"monitor\",\"cloud.read\"]',1,unixepoch()+7200)",
                        [digest_seed],
                    )?;
                    c.execute("INSERT INTO client_targets VALUES('k-existing','h-prod')", [])?;
                    c.execute(
                        "INSERT INTO client_access(key_id,host_tags,tools,actions,priority,disabled,serial,version) \
                         VALUES('k-existing','[]','[]','{}',1,0,1,1)",
                        [],
                    )?;
                    c.execute(
                        "INSERT INTO access_key_profiles(key_kind,key_id,workspace_id,note,run_mode,host_preset,host_roles_json,cloud_scope_mode,guardrails_json) \
                         VALUES('client','k-existing','personal','pre-upgrade','unattended','readonly','{\"h-prod\":{\"preset\":\"readonly\",\"tools\":[]}}','explicit','{}')",
                        [],
                    )?;
                    Ok(())
                })
                .await?;
        }

        // 2. Open with normal Database::open -> auto-migrates v26 -> v27 -> v28 -> v29 non-destructively!
        let db = Database::open(&db_path)?;
        db.with_conn(move |c| {
            let ver: i64 = c.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r.get(0))?;
            assert_eq!(ver, 29);
            // Existing settings & ai_settings preserved intact
            let flag: String = c.query_row("SELECT value FROM settings WHERE key='legacy.flag'", [], |r| r.get(0))?;
            assert_eq!(flag, "keep-me");
            let ai_exists: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM ai_settings WHERE id=1)", [], |r| r.get(0))?;
            assert!(ai_exists);
            // v28 backfilled github_account_meta for pre-existing GitHub App installation
            let (ak, login): (String, String) = c.query_row(
                "SELECT auth_kind, github_login FROM github_account_meta WHERE account_id=?",
                [gh_app_key_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            assert_eq!(ak, "github_app");
            assert_eq!(login, "utoptop");
            Ok(())
        })
        .await?;

        let st = AppState::new(cfg.clone(), db.clone());
        st.vault
            .verify_and_unlock(&db, Zeroizing::new("legacy-passphrase-331".into()))
            .await?;
        let cookie = setup_admin_session(&st).await;
        let app = crate::build_router(st.clone());

        // 3. Edit the EXISTING API key to add the GitHub App installation in unattended mode alongside SSH + Cloud!
        //    Previously this failed with HTTP 500: "no such table: app_settings".
        let (st_save, _, save_val) = http_json(
            &app,
            Method::PUT,
            "/api/v1/access-center/keys/client/k-existing",
            Some(&cookie),
            None,
            Some(json!({
                "version": 1,
                "name": "Existing AI Key",
                "workspace_id": "personal",
                "run_mode": "unattended",
                "host_ids": ["h-prod"],
                "host_preset": "readonly",
                "host_roles": {"h-prod": {"preset": "readonly", "tools": []}},
                "cloud_grants": [{"account_id": "cf-prod", "permission_preset": "read"}],
                "github_grants": [{"account_id": gh_app_key_id, "permission_preset": "read"}]
            })),
        )
        .await;
        assert_eq!(st_save, StatusCode::OK, "saving existing key with GitHub App failed: {save_val}");
        assert_eq!(save_val["ssh_grants_count"], json!(1));
        assert_eq!(save_val["cloud_grants_count"], json!(1));
        assert_eq!(save_val["github_grants_count"], json!(1));

        // 4. Existing API key immediately discovers all 4 GitHub tools + existing SSH & cloud tools via MCP!
        let (st_mcp_l, hdr_mcp_l, mcp_l) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(legacy_olk),
            Some(json!({"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}})),
        )
        .await;
        assert_eq!(st_mcp_l, StatusCode::OK);
        assert_strict_jsonrpc_mcp(&mcp_l, &hdr_mcp_l, false);
        let tool_names: Vec<&str> = mcp_l["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for required in [
            "hosts_list",
            "cloud_accounts_list",
            "cloud_api_call",
            "github_accounts_list",
            "github_repos_list",
            "github_repo_get",
            "github_api_call",
        ] {
            assert!(tool_names.contains(&required), "missing {required} in {tool_names:?}");
        }

        // 5. Lock vault & cold-restart AppState -> verify unattended GitHub App mints JWT + queries private ix-web!
        st.vault.lock().await;
        let restarted_db = Database::open(&db_path)?;
        let restarted_st = AppState::new(cfg.clone(), restarted_db);
        assert!(!restarted_st.vault.is_unlocked().await);
        let restarted_app = crate::build_router(restarted_st.clone());

        let (st_list, _, list_val) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/tools/github_repos_list",
            None,
            Some(legacy_olk),
            Some(json!({"query": "ix-web", "visibility": "private"})),
        )
        .await;
        assert_eq!(st_list, StatusCode::OK, "locked unattended github_app repos_list: {list_val}");
        assert_eq!(list_val["auth_kind"], json!("github_app"));
        assert_eq!(list_val["repos"][0]["full_name"], json!("utoptop/ix-web"));
        assert_eq!(list_val["repos"][0]["private"], json!(true));
        assert!(!list_val.to_string().contains(&minted_tok));
        assert!(!list_val.to_string().contains("PRIVATE KEY"));

        let (st_get, hdr_get, get_val) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(legacy_olk),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "github_repo_get",
                    "arguments": {
                        "owner": "utoptop",
                        "repo": "ix-web",
                        "include": ["metadata", "branches", "commits", "contents"],
                        "path": "package.json"
                    }
                }
            })),
        )
        .await;
        assert_eq!(st_get, StatusCode::OK);
        assert_strict_jsonrpc_mcp(&get_val, &hdr_get, false);
        assert_eq!(get_val["result"]["structuredContent"]["metadata"]["private"], json!(true));
        assert_eq!(get_val["result"]["structuredContent"]["branches"][0]["name"], json!("main"));
        assert_eq!(get_val["result"]["structuredContent"]["contents"]["text"], json!("{\"name\":\"ix-web\"}\n"));
        assert!(!get_val.to_string().contains(&minted_tok));

        // Read-only key cannot write while locked
        let (st_ro_w, _, ro_w_val) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/tools/github_api_call",
            None,
            Some(legacy_olk),
            Some(json!({"method": "POST", "path": "/repos/utoptop/ix-web/issues", "body": {"title": "denied"}})),
        )
        .await;
        assert_eq!(st_ro_w, StatusCode::FORBIDDEN);
        assert_eq!(ro_w_val["code"], json!("CLIENT_SCOPE"));
        assert_eq!(write_hits.load(Ordering::SeqCst), 0);

        // 6. Unlock -> upgrade existing key to read_write -> lock -> verify real write succeeds while vault is locked!
        restarted_st
            .vault
            .verify_and_unlock(&restarted_st.db, Zeroizing::new("legacy-passphrase-331".into()))
            .await?;
        let cookie2 = setup_admin_session(&restarted_st).await;
        let (st_up, _, up_val) = http_json(
            &restarted_app,
            Method::PUT,
            "/api/v1/access-center/keys/client/k-existing",
            Some(&cookie2),
            None,
            Some(json!({
                "version": 2,
                "name": "Existing AI Key",
                "workspace_id": "personal",
                "run_mode": "unattended",
                "host_ids": ["h-prod"],
                "host_preset": "readonly",
                "host_roles": {"h-prod": {"preset": "readonly", "tools": []}},
                "cloud_grants": [{"account_id": "cf-prod", "permission_preset": "read"}],
                "github_grants": [{"account_id": gh_app_key_id, "permission_preset": "read_write"}]
            })),
        )
        .await;
        assert_eq!(st_up, StatusCode::OK, "upgrade existing key to read_write: {up_val}");

        restarted_st.vault.lock().await;
        let (st_rw_ok, _, rw_ok_val) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/tools/github_api_call",
            None,
            Some(legacy_olk),
            Some(json!({"method": "POST", "path": "/repos/utoptop/ix-web/issues", "body": {"title": "App write ok"}})),
        )
        .await;
        assert_eq!(st_rw_ok, StatusCode::OK, "locked unattended write failed: {rw_ok_val}");
        assert_eq!(rw_ok_val["http_status"], json!(201));
        assert_eq!(write_hits.load(Ordering::SeqCst), 1);

        // 7. Verify github_registration update trigger invalidates stale app-% sealed grants
        restarted_st
            .db
            .with_conn(|c| {
                c.execute("UPDATE github_registration SET secret = secret || 'x' WHERE id=1", [])?;
                let sealed_cnt: i64 = c.query_row(
                    "SELECT count(*) FROM access_key_github_grants WHERE key_id='k-existing' AND sealed IS NOT NULL",
                    [],
                    |r| r.get(0),
                )?;
                assert_eq!(sealed_cnt, 0, "github_registration rotation must invalidate sealed app-% grants");
                Ok(())
            })
            .await?;

        // 8. Unlock -> revoke GitHub grant from existing key -> verify github_* vanish immediately while SSH + Cloud stay intact!
        restarted_st
            .vault
            .verify_and_unlock(&restarted_st.db, Zeroizing::new("legacy-passphrase-331".into()))
            .await?;
        let cookie3 = setup_admin_session(&restarted_st).await;
        let (st_rev, _, rev_val) = http_json(
            &restarted_app,
            Method::PUT,
            "/api/v1/access-center/keys/client/k-existing",
            Some(&cookie3),
            None,
            Some(json!({
                "version": 3,
                "name": "Existing AI Key",
                "workspace_id": "personal",
                "run_mode": "unattended",
                "host_ids": ["h-prod"],
                "host_preset": "readonly",
                "host_roles": {"h-prod": {"preset": "readonly", "tools": []}},
                "cloud_grants": [{"account_id": "cf-prod", "permission_preset": "read"}],
                "github_grants": []
            })),
        )
        .await;
        assert_eq!(st_rev, StatusCode::OK, "revoke github grant: {rev_val}");
        assert_eq!(rev_val["ssh_grants_count"], json!(1));
        assert_eq!(rev_val["cloud_grants_count"], json!(1));
        assert_eq!(rev_val["github_grants_count"], json!(0));

        let (st_after, _, after_tools) = http_json(
            &restarted_app,
            Method::GET,
            "/api/v1/client/tools",
            None,
            Some(legacy_olk),
            None,
        )
        .await;
        assert_eq!(st_after, StatusCode::OK);
        let after_names: Vec<&str> = after_tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(after_names.contains(&"hosts_list"), "SSH host tool must remain intact");
        assert!(after_names.contains(&"cloud_accounts_list"), "Cloud tool must remain intact");
        assert!(!after_names.iter().any(|n| n.starts_with("github_")), "GitHub tools must vanish immediately: {after_names:?}");

        Ok(())
    }
}
