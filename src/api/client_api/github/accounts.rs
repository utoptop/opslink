//! Identity pinning and lifecycle shared by Access Center and Projects.
//! Upstream requests never hold a database lock. The credential version and
//! verification generation fence results that arrive after a newer operation.
use super::*;
use crate::api::control::verify_session;
use chrono::{DateTime, NaiveDateTime, Utc};

pub(super) fn parse_expiry(raw: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(raw)
        .map(|t| t.timestamp())
        .ok()
        .or_else(|| {
            NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S UTC")
                .ok()
                .map(|v| v.and_utc().timestamp())
        })
}

pub(crate) fn require_active_account(c: &Connection, id: &str) -> AppResult<()> {
    let usable = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM project_keys p LEFT JOIN github_account_meta m ON p.id=m.account_id
         WHERE p.id=? AND p.kind='github' AND m.disabled_at IS NULL
         AND NOT EXISTS(SELECT 1 FROM iam_github_owners o LEFT JOIN users u ON u.username=o.creator
              WHERE o.account_id=p.id AND o.captured=1 AND (u.username IS NULL OR u.disabled=1 OR u.role<>'admin'))
         AND (m.expires_at IS NULL OR m.expires_at>unixepoch()))",
        [id], |r| r.get::<_,bool>(0),
    )?;
    if !usable {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "GITHUB_ACCOUNT_INACTIVE".into(),
            message: "GitHub account is unavailable, disabled or expired".into(),
            details: Value::Null,
        });
    }
    Ok(())
}

fn audit(c: &Connection, id: &str, actor: &str, action: &str, status: &str) -> AppResult<()> {
    c.execute(
        "INSERT INTO jobs(kind,target,actor,finished,status) VALUES(?,?,?,unixepoch(),?)",
        params![action, id, actor, status],
    )?;
    operations::audit(c, id, actor, action, id, status, &Uuid::new_v4().to_string(), json!({}))
}

pub(super) fn mismatch() -> AppError {
    AppError::Structured {
        status: StatusCode::CONFLICT,
        code: "GITHUB_IDENTITY_MISMATCH".into(),
        message: "GitHub account identity changed. Add a separate account instead.".into(),
        details: Value::Null,
    }
}

fn valid_login(name: &str) -> bool {
    (1..=100).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[derive(Clone, Serialize)]
pub(crate) struct Subject {
    pub github_id: i64,
    pub github_login: String,
    pub account_type: String,
    pub avatar_url: String,
}

impl Subject {
    pub(crate) fn parse(user: &Value) -> AppResult<Self> {
        let github_id = user["id"]
            .as_i64()
            .filter(|v| *v > 0)
            .ok_or_else(|| bad("GitHub did not return a numeric account ID"))?;
        let login = user["login"]
            .as_str()
            .filter(|v| valid_login(v))
            .ok_or_else(|| bad("GitHub did not return a valid account login"))?;
        let account_type = match user["type"].as_str() {
            Some("Organization") => "Organization",
            Some("Enterprise") => "Enterprise",
            Some("Bot") => "Bot",
            _ => "User",
        };
        // The upstream URL may include query data or non-GitHub origins.
        // Only publish a canonical avatar URL bound to the validated subject.
        Ok(Self {
            github_id,
            github_login: login.into(),
            account_type: account_type.into(),
            avatar_url: format!("https://avatars.githubusercontent.com/u/{github_id}?v=4"),
        })
    }
}

#[derive(Serialize)]
struct Profile {
    #[serde(flatten)]
    subject: Subject,
    auth_kind: &'static str,
    scopes: Vec<String>,
    permissions: Value,
    private_repos_access: bool,
    orgs: Vec<String>,
    installation_id: Option<i64>,
    app_id: Option<String>,
    repository_selection: String,
    expires_at: Option<i64>,
    installation_token_expires_at: Option<i64>,
    rate_limit_limit: Option<i64>,
    rate_limit_remaining: Option<i64>,
    rate_limit_reset: Option<i64>,
}

impl Profile {
    fn result(&self, account_id: &str) -> AppResult<Value> {
        let mut v = serde_json::to_value(self)?;
        v["verified"] = json!(true);
        v["account_id"] = json!(account_id);
        v["purpose"] = json!("repo_access");
        Ok(v)
    }

    fn record(&self, c: &Connection, id: &str, actor: &str) -> AppResult<()> {
        let changed = c.execute(
            "INSERT INTO github_account_meta(account_id,auth_kind,github_id,github_login,account_type,
                avatar_url,scopes_json,permissions_json,private_repos_access,orgs_json,installation_id,
                app_id,repository_selection,expires_at,installation_token_expires_at,
                rate_limit_limit,rate_limit_remaining,rate_limit_reset,verified_at,updated_at)
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,unixepoch(),unixepoch())
             ON CONFLICT(account_id) DO UPDATE SET github_id=excluded.github_id,
                github_login=excluded.github_login, account_type=excluded.account_type, avatar_url=excluded.avatar_url,
                scopes_json=excluded.scopes_json, permissions_json=excluded.permissions_json,
                private_repos_access=excluded.private_repos_access, orgs_json=excluded.orgs_json,
                installation_id=excluded.installation_id, app_id=excluded.app_id,
                repository_selection=excluded.repository_selection, expires_at=excluded.expires_at,
                installation_token_expires_at=excluded.installation_token_expires_at,
                rate_limit_limit=excluded.rate_limit_limit, rate_limit_remaining=excluded.rate_limit_remaining,
                rate_limit_reset=excluded.rate_limit_reset, last_error=NULL, verified_at=unixepoch(), updated_at=unixepoch()
             WHERE auth_kind=excluded.auth_kind AND (github_id IS NULL OR github_id=excluded.github_id)
                AND (installation_id IS NULL OR installation_id=excluded.installation_id)
                AND (app_id IS NULL OR app_id=excluded.app_id)",
            params![id, self.auth_kind,self.subject.github_id,self.subject.github_login,self.subject.account_type,
                self.subject.avatar_url,json!(self.scopes).to_string(),self.permissions.to_string(),
                self.private_repos_access,json!(self.orgs).to_string(),self.installation_id,self.app_id,
                self.repository_selection,self.expires_at,self.installation_token_expires_at,
                self.rate_limit_limit,self.rate_limit_remaining,self.rate_limit_reset],
        )?;
        if changed != 1 {
            return Err(mismatch());
        }
        c.execute(
            "UPDATE project_keys SET verified=unixepoch() WHERE id=? AND kind='github'",
            [id],
        )?;
        audit(c, id, actor, "github.account.verify", "success")
    }
}

fn checked_json(response: &GithubHttpResult) -> AppResult<Value> {
    if !response.ok {
        return Err(AppError::Structured {
            status: StatusCode::BAD_GATEWAY,
            code: "GITHUB_VERIFY_FAILED".into(),
            message: format!("GitHub verification failed (HTTP {})", response.status),
            details: json!({"upstream_status":response.status,"rate_limit_reset":response.rate_limit_reset}),
        });
    }
    if response.truncated_read {
        return Err(AppError::Upstream(
            "GitHub verification response exceeded the size limit".into(),
        ));
    }
    serde_json::from_slice(&response.body_raw)
        .map_err(|_| AppError::Upstream("Invalid GitHub verification response".into()))
}

async fn user(token: &str) -> AppResult<(Subject, GithubHttpResult)> {
    let resp = raw_github_request(HttpMethod::GET, "/user", &[], None, token).await?;
    let subject = Subject::parse(&checked_json(&resp)?)?;
    if subject.github_login.contains(token)
        || resp.expires_at.is_some_and(|t| t <= Utc::now().timestamp())
    {
        return Err(bad("Invalid or expired GitHub credential"));
    }
    Ok((subject, resp))
}

async fn token_profile(token: &str, auth_kind: &'static str) -> AppResult<Profile> {
    let (subject, response) = user(token).await?;
    let scopes: Vec<_> = response
        .oauth_scopes
        .iter()
        .filter(|s| {
            !s.contains(token)
                && s.len() <= 80
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b":._-".contains(&b))
        })
        .cloned()
        .collect();
    let private_params = [
        ("visibility".into(), "private".into()),
        (
            "affiliation".into(),
            "owner,collaborator,organization_member".into(),
        ),
        ("per_page".into(), "1".into()),
    ];
    let org_params = [("per_page".into(), "100".into())];
    let (private, orgs) = tokio::join!(
        raw_github_request(HttpMethod::GET, "/user/repos", &private_params, None, token),
        raw_github_request(HttpMethod::GET, "/user/orgs", &org_params, None, token)
    );
    let private_probe = private
        .as_ref()
        .ok()
        .and_then(|r| checked_json(r).ok())
        .and_then(|data| {
            data.as_array()
                .map(|repos| repos.iter().any(|v| v["private"] == true))
        });
    let orgs_data = orgs.as_ref().ok().and_then(|r| checked_json(r).ok());
    let orgs_list = orgs_data.as_ref().and_then(Value::as_array);
    let org_names: Vec<String> = orgs_list
        .into_iter()
        .flatten()
        .filter_map(|v| v["login"].as_str())
        .filter(|name| valid_login(name) && !name.contains(token))
        .map(str::to_owned)
        .collect();
    let token_kind = if token.starts_with("github_pat_") {
        "fine_grained_pat"
    } else if token.starts_with("ghp_") {
        "classic_pat"
    } else if token.starts_with("gho_") {
        "oauth_token"
    } else {
        auth_kind
    };
    let rate = [Some(&response), private.as_ref().ok(), orgs.as_ref().ok()]
        .into_iter()
        .flatten()
        .filter(|r| r.rate_limit_remaining.is_some())
        .min_by_key(|r| r.rate_limit_remaining)
        .unwrap_or(&response);
    Ok(Profile {
        subject,
        auth_kind,
        private_repos_access: private_probe == Some(true)
            || scopes.iter().any(|s| s == "repo" || s == "repo:all"),
        permissions: json!({"token_kind":token_kind,"oauth_scopes":scopes,"private_repos_probe":private_probe,
            "orgs_count":org_names.len(),"orgs_complete":orgs_list.is_some() && orgs.as_ref().is_ok_and(|o|!o.has_more)}),
        scopes,
        orgs: org_names,
        installation_id: None,
        app_id: None,
        repository_selection: String::new(),
        expires_at: response.expires_at,
        installation_token_expires_at: None,
        rate_limit_limit: rate.rate_limit_limit,
        rate_limit_remaining: rate.rate_limit_remaining,
        rate_limit_reset: rate.rate_limit_reset,
    })
}

async fn app_profile(st: &AppState, snapshot: &Snapshot, plain: &str) -> AppResult<Profile> {
    let (reference, app, fingerprint) = installation::open(
        st, &snapshot.id, plain, &snapshot.ciphertext, snapshot.version, false,
    ).await?;
    let installation = reference.installation as i64;
    // An installation can have zero repositories. Its owner comes from the
    // authenticated installation resource, never the first repository owner.
    let jwt = crate::api::projects::github_sign_jwt(
        &app.client_id,
        &app.private_key,
        Utc::now().timestamp(),
    )?;
    let info = raw_github_request(
        HttpMethod::GET,
        &format!("/app/installations/{installation}"),
        &[],
        None,
        &jwt,
    )
    .await?;
    let details = checked_json(&info)?;
    if details["id"] != installation
        || details["app_id"].as_i64().map(|v| v.to_string()).as_deref() != Some(app.app_id.as_str())
        || !details["suspended_at"].is_null()
    {
        return Err(mismatch());
    }
    // An absent type is not evidence that /user/repos targets a personal installation.
    if !matches!(details["account"]["type"].as_str(), Some("User" | "Organization" | "Enterprise")) {
        return Err(bad("GitHub did not return an installation owner type"));
    }
    let subject = Subject::parse(&details["account"])?;
    let minted =
        mint_app_installation_token(&app.client_id, &app.private_key, reference.installation)
            .await?;
    let repos = raw_github_request(
        HttpMethod::GET,
        "/installation/repositories",
        &[("per_page".into(), "30".into())],
        None,
        &minted.token,
    )
    .await?;
    if github_app_fingerprint(st, &snapshot.id).await? != fingerprint {
        return Err(stale());
    }
    let body = checked_json(&repos)?;
    let items = body["repositories"]
        .as_array()
        .ok_or_else(|| bad("Invalid GitHub installation repository list"))?;
    let permissions = safe_permissions(&minted.permissions);
    let selection = match minted.repository_selection.as_str() {
        "all" => "all",
        "selected" => "selected",
        _ => details["repository_selection"].as_str()
            .filter(|value| matches!(*value, "all" | "selected"))
            .ok_or_else(|| bad("GitHub did not return the installation repository selection"))?,
    };
    let orgs = if subject.account_type == "Organization" {
        vec![subject.github_login.clone()]
    } else {
        vec![]
    };
    Ok(Profile {
        subject,
        auth_kind: "github_app",
        scopes: permission_scopes(&permissions),
        permissions,
        private_repos_access: items.iter().any(|v| v["private"] == true),
        orgs,
        installation_id: Some(installation),
        app_id: Some(reference.app_id),
        repository_selection: selection.into(),
        expires_at: None,
        installation_token_expires_at: minted.expires_at,
        rate_limit_limit: repos.rate_limit_limit,
        rate_limit_remaining: repos.rate_limit_remaining,
        rate_limit_reset: repos.rate_limit_reset,
    })
}

pub(crate) fn safe_permissions(value: &Value) -> Value {
    let mut permissions = json!({});
    for (k, v) in value.as_object().into_iter().flatten() {
        if k.len() <= 80
            && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            && matches!(v.as_str(), Some("read" | "write" | "admin"))
        {
            permissions[k] = v.clone();
        }
    }
    permissions
}

pub(crate) fn permission_scopes(permissions: &Value) -> Vec<String> {
    permissions
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(key, v)| Some(format!("{key}:{}", v.as_str()?)))
        .collect()
}

/// Both the GitHub account route and legacy Projects route end here. A
/// replacement always proves continuity, even when verify=false is supplied.
pub(crate) async fn save_pat(
    st: &AppState,
    auth: UnlockedAuth,
    id: Option<String>,
    version: Option<i64>,
    label: String,
    token: String,
    verify: bool,
) -> AppResult<Value> {
    save_token(
        st,
        auth,
        id,
        version,
        Zeroizing::new(token),
        TokenSource::Pat { label, verify },
    )
    .await
}

pub(super) enum TokenSource {
    Pat { label: String, verify: bool },
    OAuth { private_repos: bool },
}

// OAuth can only enter through the server-side authorization-code exchange.
// Both paths share the original AAD, version fence and immutable subject checks.
pub(super) async fn save_token(
    st: &AppState,
    auth: UnlockedAuth,
    id: Option<String>,
    version: Option<i64>,
    token: Zeroizing<String>,
    source: TokenSource,
) -> AppResult<Value> {
    let raw = token.trim();
    if !(8..=4096).contains(&raw.len()) || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(bad("请输入完整的 GitHub Token"));
    }
    let valid_label = |label: &str| {
        !label.is_empty()
            && label.chars().count() <= 60
            && !label.chars().any(char::is_control)
            && !label.contains(raw)
    };
    let (kind, verify) = match &source {
        TokenSource::Pat { label, verify } => {
            if !valid_label(label.trim()) {
                return Err(bad("请输入有效的 GitHub 账户名称，请勿将令牌用作名称"));
            }
            ("pat", *verify)
        }
        TokenSource::OAuth { .. } => ("oauth", true),
    };
    if id.as_deref().is_some_and(|id| infer_auth_kind(id) != kind) {
        return Err(bad("GitHub App / OAuth 连接请通过 GitHub 重新授权"));
    }
    let create = id.is_none();
    let id = id.unwrap_or_else(|| {
        if kind == "oauth" {
            format!("oauth-{}", Uuid::new_v4())
        } else {
            Uuid::new_v4().to_string()
        }
    });
    let aad = key_aad(&id);
    let expected = if !create {
        let key = id.clone();
        let requester = auth.clone();
        let (current, pinned, old) = st
            .db
            .with_conn(move |c| {
                verify_session(c,&requester)?;
                require_github_owner(c,&key,&requester.session.identity.username)?;
                c.query_row(
                    "SELECT p.version,m.github_id,p.ciphertext FROM project_keys p
                LEFT JOIN github_account_meta m ON m.account_id=p.id
                WHERE p.id=? AND p.kind='github'",
                    [key],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, Option<i64>>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    },
                )
                .optional()?
                .ok_or_else(stale)
            })
            .await?;
        if version.is_some_and(|v| v != current) {
            return Err(stale());
        }
        // On an upgraded installation the stored login can be stale or reused.
        // Only a live lookup using the original credential can establish its ID.
        let pinned = match pinned {
            Some(id) => id,
            None => {
                let prior = st.vault.decrypt(aad.as_bytes(), &old).await?;
                user(&prior).await.map_err(|_|AppError::Conflict(
                    "Cannot establish the previous GitHub identity. Verify it first or add a separate account.".into()))?.0.github_id
            }
        };
        Some((current, pinned))
    } else {
        None
    };
    let profile = if verify || !create {
        let p = token_profile(raw, kind).await?;
        if expected.is_some_and(|(_, pin)| pin != p.subject.github_id) {
            return Err(mismatch());
        }
        Some(p)
    } else {
        None
    };
    let label = match source {
        TokenSource::Pat { label, .. } => label.trim().to_owned(),
        TokenSource::OAuth { private_repos } => {
            let profile = profile.as_ref().ok_or_else(stale)?;
            if !user_oauth::scope_matches(profile.scopes.iter().map(String::as_str), private_repos)
            {
                return Err(bad("GitHub OAuth permissions changed"));
            }
            let label = format!("GitHub OAuth · @{}", profile.subject.github_login);
            if !valid_label(&label) {
                return Err(bad("Invalid GitHub OAuth account label"));
            }
            label
        }
    };
    if !auth.session.identity.unlocked(st).await {
        return Err(AppError::VaultLocked);
    }
    let ciphertext = st.vault.encrypt(aad.as_bytes(), raw).await?;
    let verification = profile.as_ref().map(|p| p.result(&id)).transpose()?;
    let key = id.clone();
    let (version, affected) = st.db.with_conn(move |c| {
        let tx = c.unchecked_transaction()?;
        verify_session(&tx, &auth)?;
        let actor = &auth.session.identity.username;
        if tx.prepare_cached("SELECT 1 FROM project_keys WHERE label=? AND id!=?")?
            .exists(params![label, key])? {
            return Err(bad("该 GitHub 账户名称已存在"));
        }
        let version = if let Some((version, _)) = expected {
            require_github_owner(&tx,&key,actor)?;
            if tx.prepare_cached("SELECT 1 FROM project_releases WHERE key_id=? AND status='running'")?
                .exists([&key])? {
                return Err(AppError::Conflict("有正在运行的部署任务依赖该 GitHub 凭据".into()));
            }
            let updated = tx.execute(
                "UPDATE project_keys SET label=?, ciphertext=?, version=version+1, verified=NULL, updated=unixepoch()
                 WHERE id=? AND kind='github' AND version=?",
                params![label, ciphertext, key, version],
            )?;
            if updated != 1 {
                return Err(stale());
            }
            version + 1
        } else {
            tx.execute(
                "INSERT INTO project_keys(id,kind,label,ciphertext) VALUES(?,'github',?,?)",
                params![key, label, ciphertext],
            )?;
            1
        };
        if let Some(profile) = profile {
            if kind == "oauth" && tx.prepare_cached(
                "SELECT 1 FROM github_account_meta WHERE auth_kind='oauth' AND github_id=? AND account_id!=?"
            )?.exists(params![profile.subject.github_id,key])? {
                return Err(AppError::Conflict("请在已有的 GitHub OAuth 账户上重新授权".into()));
            }
            profile.record(&tx, &key, actor)?;
        } else {
            tx.execute("INSERT INTO github_account_meta(account_id,auth_kind) VALUES(?,'pat')", [&key])?;
        }
        let action = if create { "github.account.create" } else { "github.account.rotate" };
        audit(&tx, &key, actor, action, "success")?;
        let affected = query_affected_unattended_github_keys(&tx, &key)?;
        tx.commit()?;
        Ok((version, affected))
    }).await?;
    Ok(json!({"ok":true,"id":id,"account_id":id,"version":version,
        "affected_unattended_keys":affected,"verification":verification}))
}

/// Must run inside the caller's transaction, including webhook receipt.
/// Repeated suspensions cancel an in-flight reactivation without duplicating
/// the version bump or audit event.
pub(crate) fn suspend_account(c: &Connection, id: &str, actor: &str) -> AppResult<()> {
    ensure_meta(c, id)?;
    let affected = c.execute(
        "UPDATE github_account_meta SET disabled_at=unixepoch(),updated_at=unixepoch()
        WHERE account_id=? AND disabled_at IS NULL",
        [id],
    )?;
    c.execute(
        "UPDATE github_account_meta SET verify_generation=verify_generation+1 WHERE account_id=?",
        [id],
    )?;
    if affected == 1 {
        c.execute("UPDATE project_keys SET version=version+1,updated=unixepoch() WHERE id=? AND kind='github'",[id])?;
        audit(c, id, actor, "github.account.disable", "success")?;
    }
    Ok(())
}

fn ensure_meta(c: &Connection, id: &str) -> AppResult<()> {
    c.execute(
        "INSERT OR IGNORE INTO github_account_meta(account_id,auth_kind)
        SELECT id,? FROM project_keys WHERE id=? AND kind='github'",
        params![infer_auth_kind(id), id],
    )?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ChangeStatus {
    version: i64,
    disabled: bool,
}

pub(super) async fn change_status(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<ChangeStatus>,
) -> AppResult<Json<Value>> {
    if !req.disabled {
        let verified = verify(&st, &id, auth, Some(req.version)).await?;
        return Ok(Json(
            json!({"ok":true,"id":id,"version":verified["version"],"disabled":false,
            "affected_unattended_keys":verified["affected_unattended_keys"]}),
        ));
    }
    let key = id.clone();
    let affected = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            verify_session(&tx, &auth)?;
            require_github_owner(&tx,&key,&auth.session.identity.username)?;
            let current = tx.prepare_cached(
            "SELECT 1 FROM project_keys p LEFT JOIN github_account_meta m ON p.id=m.account_id
             WHERE p.id=? AND p.kind='github' AND p.version=? AND m.disabled_at IS NULL"
        )?.exists(params![key, req.version])?;
            if !current {
                return Err(stale());
            }
            let keys = query_affected_unattended_github_keys(&tx, &key)?;
            suspend_account(&tx, &key, &auth.session.identity.username)?;
            tx.commit()?;
            Ok(keys)
        })
        .await?;
    crate::api::projects::github_forget_tokens(&st, &id).await;
    Ok(Json(
        json!({"ok":true,"id":id,"version":req.version+1,"disabled":true,"affected_unattended_keys":affected}),
    ))
}

pub(crate) async fn verify_account_inner(
    st: &AppState,
    id: &str,
    auth: UnlockedAuth,
) -> AppResult<Value> {
    crate::api::projects::github_forget_tokens(st, id).await;
    verify(st, id, auth, None).await
}

struct Snapshot {
    id: String,
    version: i64,
    generation: i64,
    ciphertext: String,
}

impl Snapshot {
    fn begin(c: &Connection, id: String, resume: Option<i64>) -> AppResult<Self> {
        let tx = c.unchecked_transaction()?;
        ensure_meta(&tx, &id)?;
        let (version,ciphertext,disabled)=tx.query_row("SELECT p.version,p.ciphertext,m.disabled_at IS NOT NULL
            FROM project_keys p JOIN github_account_meta m ON p.id=m.account_id WHERE p.id=? AND p.kind='github'",
            [&id],|r|Ok((r.get(0)?,r.get(1)?,r.get::<_,bool>(2)?))).optional()?.ok_or_else(stale)?;
        if resume.is_some_and(|v| v != version || !disabled) {
            return Err(stale());
        }
        let generation = tx.query_row(
            "UPDATE github_account_meta SET verify_generation=verify_generation+1
            WHERE account_id=? RETURNING verify_generation",
            [&id],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(Self {
            id,
            version,
            generation,
            ciphertext,
        })
    }

    fn check(&self, c: &Connection) -> AppResult<()> {
        if !c.query_row("SELECT EXISTS(SELECT 1 FROM project_keys p JOIN github_account_meta m ON p.id=m.account_id
            WHERE p.id=? AND p.kind='github' AND p.version=? AND m.verify_generation=?)",
            params![self.id,self.version,self.generation],|r|r.get::<_,bool>(0))?{
            return Err(stale());
        }
        Ok(())
    }
}

async fn verify(
    st: &AppState,
    id: &str,
    auth: UnlockedAuth,
    resume: Option<i64>,
) -> AppResult<Value> {
    let key = id.to_owned();
    let requester = auth.clone();
    let snapshot = st
        .db
        .with_conn(move |c| {
            verify_session(c,&requester)?;
            require_github_owner(c,&key,&requester.session.identity.username)?;
            Snapshot::begin(c, key, resume)
        })
        .await?;
    let plain = st
        .vault
        .decrypt(key_aad(id).as_bytes(), &snapshot.ciphertext)
        .await?;
    let result = match infer_auth_kind(id) {
        "github_app" => app_profile(st, &snapshot, &plain).await,
        kind => token_profile(&plain, kind).await,
    };
    drop(plain);
    if !auth.session.identity.unlocked(st).await {
        return Err(AppError::VaultLocked);
    }
    st.db.with_conn(move |c| {
        let tx = c.unchecked_transaction()?;
        verify_session(&tx, &auth)?;
        require_github_owner(&tx,&snapshot.id,&auth.session.identity.username)?;
        snapshot.check(&tx)?;
        let id = &snapshot.id;
        let actor = &auth.session.identity.username;
        let verified = result.and_then(|profile| {
            profile.record(&tx, id, actor)?;
            profile.result(id)
        });
        let mut value = match verified {
            Ok(v) => v,
            Err(error) if matches!(error, AppError::Internal(_)) => return Err(error),
            Err(error) => {
                // Persist a bounded diagnostic, never an upstream message or response.
                let status = error.details().and_then(|v| v["upstream_status"].as_u64());
                let message = match status {
                    Some(code) => format!("GitHub HTTP {code}"),
                    None => error.code().to_owned(),
                };
                // A rejected user credential or a changed account identity invalidates
                // the previous trust decision. Network errors and rate limits do not.
                if error.code() == "GITHUB_IDENTITY_MISMATCH"
                    || (status == Some(401) && infer_auth_kind(id) != "github_app") {
                    suspend_account(&tx, id, actor)?;
                }
                tx.execute(
                    "UPDATE github_account_meta SET last_error=?, verified_at=NULL, updated_at=unixepoch()
                     WHERE account_id=?",
                    params![message, id],
                )?;
                tx.execute("UPDATE project_keys SET verified=NULL WHERE id=?", [id])?;
                audit(&tx, id, actor, "github.account.verify", "failed")?;
                tx.commit()?;
                return Err(error);
            }
        };
        if resume.is_some() {
            let updated = tx.execute(
                "UPDATE github_account_meta SET disabled_at=NULL WHERE account_id=? AND disabled_at IS NOT NULL",
                [id],
            )?;
            if updated != 1 {
                return Err(stale());
            }
            // A permission refresh may already have advanced the key version.
            value["version"] = json!(tx.query_row(
                "UPDATE project_keys SET version=version+1, updated=unixepoch() WHERE id=? RETURNING version",
                [id], |r| r.get::<_,i64>(0),
            )?);
            value["affected_unattended_keys"] = json!(query_affected_unattended_github_keys(&tx, id)?);
            audit(&tx, id, actor, "github.account.enable", "success")?;
        }
        tx.commit()?;
        Ok(value)
    }).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{
        auth::{AuthSession, SESSION_COOKIE_NAME},
        identity::{Credentials, lookup},
    };
    use axum_extra::extract::cookie::CookieJar;

    #[tokio::test]
    async fn verification_generation_and_version_reject_stale_results() -> AppResult<()> {
        let db = Database::open_in_memory()?;
        db.with_conn(|c|{
            c.execute("INSERT INTO project_keys(id,kind,label,ciphertext) VALUES('k','github','fixture','dummy')",[])?;
            let older=Snapshot::begin(c,"k".into(),None)?;
            let newer=Snapshot::begin(c,"k".into(),None)?;
            assert!(older.check(c).is_err());
            newer.check(c)?;
            c.execute("UPDATE project_keys SET version=version+1 WHERE id='k'",[])?;
            assert!(newer.check(c).is_err());
            c.execute("UPDATE github_account_meta SET github_id=42,expires_at=unixepoch()-1",[])?;
            assert!(require_active_account(c,"k").is_err());
            assert!(c.execute("UPDATE github_account_meta SET github_id=43",[]).is_err());
            assert!(c.execute("UPDATE github_account_meta SET github_id=NULL",[]).is_err());
            c.execute("UPDATE github_account_meta SET expires_at=NULL",[])?;
            require_active_account(c,"k")?;
            suspend_account(c,"k","webhook")?;
            let resume=Snapshot::begin(c,"k".into(),Some(3))?;
            suspend_account(c,"k","webhook")?;
            assert!(resume.check(c).is_err());
            assert!(require_active_account(c,"k").is_err());
            Ok(())
        }).await
    }

    #[tokio::test]
    async fn verified_pat_must_match_subject_and_suspend_clears_sealed_grants() -> AppResult<()> {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = crate::config::Config::from_env();
        cfg.data_dir = dir.path().into();
        let st = AppState::new(cfg, Database::open_in_memory()?);
        let (jar, _) = crate::api::auth::setup(
            State(st.clone()),
            CookieJar::new(),
            Json(Credentials {
                username: "account-owner".into(),
                password: "fixture-account-password".into(),
                ..Default::default()
            }),
        )
        .await?;
        let hash = hash_session_token(jar.get(SESSION_COOKIE_NAME).unwrap().value());
        let auth = UnlockedAuth {
            session: AuthSession {
                token_hash: hash.clone(),
                identity: lookup(&st, hash).await?,
            },
        };
        let server = Router::new()
            .route(
                "/user",
                get(|headers: HeaderMap| async move {
                    let token = headers["authorization"].to_str().unwrap();
                    let body = if token.ends_with("no-subject") {
                        json!({"login":"old"})
                    } else if token.ends_with("different") {
                        json!({"id":44,"login":"old"})
                    } else if token.ends_with("renamed") {
                        json!({"id":42,"login":"new"})
                    } else {
                        json!({"id":42,"login":"old","avatar_url":"https://example.org/tracker"})
                    };
                    (
                        [
                            ("x-oauth-scopes", "read:org, repo"),
                            ("x-ratelimit-limit", "60"),
                            ("x-ratelimit-remaining", "59"),
                            ("x-ratelimit-reset", "2100000000"),
                            (
                                "github-authentication-token-expiration",
                                "2099-01-01 00:00:00 UTC",
                            ),
                        ],
                        Json(body),
                    )
                }),
            )
            .route(
                "/user/orgs",
                get(|| async { Json(json!([{"login":"demo-org"}])) }),
            )
            .route("/user/repos", get(|| async { Json(json!([])) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _guard =
            lock_test_github_api_base(format!("http://{}", listener.local_addr().unwrap())).await;
        let server = tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
        let save = |id: Option<String>, token: &str, verify: bool| {
            save_pat(
                &st,
                auth.clone(),
                id,
                Some(1),
                "Example".into(),
                token.into(),
                verify,
            )
        };
        assert!(save(None, "fixture-no-subject", true).await.is_err());
        assert!(st.db.with_conn(list_accounts_conn).await?.is_empty());
        let account = save(None, "fixture-original", true).await?;
        let id = account["id"].as_str().unwrap().to_owned();
        assert_eq!(account["verification"]["github_id"], 42);
        for token in ["fixture-different", "fixture-no-subject"] {
            assert!(save(Some(id.clone()), token, false).await.is_err());
        }
        let active = crate::api::projects::credential(&st, &id, Some("github")).await?;
        assert_eq!(active.version, 1);
        assert!(active.token.as_str() == "fixture-original");
        let renamed = save(Some(id.clone()), "fixture-renamed", false).await?;
        assert_eq!(renamed["version"], 2);
        let listing = st.db.with_conn(list_accounts_conn).await?;
        assert_eq!(listing[0]["github_login"], "new");
        assert_eq!(listing[0]["rate_limit_remaining"], 59);
        assert_eq!(listing[0]["rate_limit_reset"], 2100000000);
        assert_eq!(listing[0]["expires_at"], 4070908800_i64);
        assert_eq!(listing[0]["orgs"], json!(["demo-org"]));
        assert!(!json!(listing).to_string().contains("fixture-"));
        st.db.with_conn(|c|{
            c.execute("INSERT INTO access_key_github_grants(key_kind,key_id,account_id,generation,binding,sealed)
                SELECT 'client','test',id,'gen','bind','seal' FROM project_keys",[])?;
            Ok(())
        }).await?;
        let status = |version, disabled| {
            change_status(
                State(st.clone()),
                auth.clone(),
                Path(id.clone()),
                Json(ChangeStatus { version, disabled }),
            )
        };
        assert!(status(1, true).await.is_err());
        assert_eq!(status(2, true).await?.0["version"], 3);
        assert!(
            crate::api::projects::credential(&st, &id, Some("github"))
                .await
                .is_err()
        );
        assert!(st.db.with_conn(list_bound_accounts_conn).await?.is_empty());
        assert_eq!(status(3, false).await?.0["version"], 4);
        st.db.with_conn(|c|{
            assert!(c.query_row("SELECT sealed IS NULL AND binding IS NULL AND generation IS NULL FROM access_key_github_grants",[],|r|r.get::<_,bool>(0))?);
            Ok(())
        }).await?;
        server.abort();
        Ok(())
    }
}
