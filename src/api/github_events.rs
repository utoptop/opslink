//! GitHub ingress. HMAC verification precedes JSON parsing. The only
//! synchronous security effect is revocation. Durable processing can link a
//! summary to local services but cannot execute a deployment or make API calls.
use super::workspaces::integrations::require_github_owner;
use super::{
    client_api::github::suspend_account, control::verify_session, projects::github_forget_tokens,
};
use crate::{
    ai::redactor::redact_sensitive,
    error::{AppError, AppResult},
    security::{auth::UnlockedAuth, unattended},
    state::AppState,
};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{DefaultBodyLimit, Path, Query, Request, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use ring::hmac;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

const EVENTS: &[&str] = &[
    "push",
    "pull_request",
    "release",
    "workflow_run",
    "workflow_job",
    "issues",
    "issue_comment",
    "installation",
    "installation_repositories",
];
const BODY_LIMIT: usize = 1024 * 1024;
static INGRESS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/github/accounts/{id}/webhook",
            get(status)
                .put(configure)
                .layer(DefaultBodyLimit::max(8192)),
        )
        .route("/github/accounts/{id}/events", get(events))
        .route("/github/accounts/{id}/events/{event}/retry", post(retry))
        .route("/github/webhooks/{id}", post(receive))
        .route("/projects/github/webhook", post(manifest_delivery))
        .route("/projects/github/apps/{app_id}/webhook", post(app_delivery))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    version: i64,
    enabled: bool,
    events: Vec<String>,
    secret: Option<String>,
    unattended: Option<bool>,
}

#[derive(Serialize, Deserialize)]
struct Background {
    generation: String,
    binding: String,
    sealed: String,
}

#[derive(Default)]
struct Hook {
    version: i64,
    enabled: bool,
    events: Vec<String>,
    ciphertext: String,
    background: Option<String>,
    account_version: i64,
    disabled: bool,
    installation: Option<i64>,
    app_id: Option<String>,
}

fn load(c: &Connection, id: &str) -> AppResult<Hook> {
    let (mut h, events) = c
        .query_row(
            "SELECT k.version, m.disabled_at IS NOT NULL,
         CASE WHEN m.auth_kind='github_app' THEN coalesce(m.installation_id,0) END,m.app_id,
         coalesce(w.version,0),coalesce(w.enabled,0),coalesce(w.events_json,'[]'),
         coalesce(w.ciphertext,''),w.background
         FROM project_keys k LEFT JOIN github_account_meta m ON m.account_id=k.id
         LEFT JOIN github_webhooks w ON w.account_id=k.id WHERE k.kind='github' AND k.id=?",
            [id],
            |r| {
                Ok((
                    Hook {
                        account_version: r.get(0)?,
                        disabled: r.get(1)?,
                        installation: r.get(2)?,
                        app_id: r.get(3)?,
                        version: r.get(4)?,
                        enabled: r.get(5)?,
                        ciphertext: r.get(7)?,
                        background: r.get(8)?,
                        ..Default::default()
                    },
                    r.get::<_, String>(6)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("GitHub account not found".into()))?;
    h.events = serde_json::from_str(&events)?;
    Ok(h)
}

fn changed() -> AppError {
    AppError::Conflict("GitHub account or webhook changed, reload settings".into())
}

fn aad(id: &str, version: i64) -> String {
    format!("opslink:github-webhook:{id}:{version}")
}

async fn status(
    State(st): State<AppState>,
    Path(id): Path<String>,
    auth: UnlockedAuth,
) -> AppResult<Json<Value>> {
    let (_, ready, _) = unattended::check_readiness(&st).await;
    st.db
        .with_conn(move |c| {
            verify_session(c, &auth)?;
            require_github_owner(c,&id,&auth.session.identity.username)?;
            let h = load(c, &id)?;
            let (last, pending, failed) = c.query_row(
                "SELECT (SELECT received_at FROM github_deliveries WHERE account_id=?1 ORDER BY id DESC LIMIT 1),
             count(*) FILTER (WHERE status='pending'), count(*) FILTER (WHERE status='failed')
             FROM github_deliveries WHERE account_id=?1 AND status IN ('pending','failed')",
                [&id],
                |r| Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
            )?;
            Ok(Json(json!({
                "enabled":h.enabled,"configured":h.version>0,"version":h.version,"events":h.events,
                "supported_events":EVENTS,"url":format!("/api/v1/github/webhooks/{id}"),
                "last_received_at":last,"pending":pending,"failed":failed,
                "unattended":h.background.is_some(),"unattended_ready":ready
            })))
        })
        .await
}

async fn configure(
    State(st): State<AppState>,
    Path(id): Path<String>,
    auth: UnlockedAuth,
    input: Result<Json<Settings>, JsonRejection>,
) -> AppResult<Json<Value>> {
    let Json(mut input) =
        input.map_err(|_| AppError::BadRequest("Invalid webhook settings".into()))?;
    let supplied = input.secret.take().map(Zeroizing::new);
    if input.events.len() > EVENTS.len()
        || input.events.iter().any(|s| !EVENTS.contains(&s.as_str()))
    {
        return Err(AppError::BadRequest(
            "Unsupported webhook subscription".into(),
        ));
    }
    input.events.sort_unstable();
    input.events.dedup();
    let account = id.clone();
    let requester = auth.clone();
    let h = st
        .db
        .with_conn(move |c| {
            verify_session(c, &requester)?;
            require_github_owner(c, &account, &requester.session.identity.username)?;
            load(c, &account)
        })
        .await?;
    if input.version != h.version || (h.disabled && input.enabled) {
        return Err(changed());
    }
    let secret = match supplied {
        Some(s)
            if (32..=128).contains(&s.len())
                && s.bytes().all(|b| b.is_ascii_graphic())
                && !["github_pat_", "ghp_", "ghs_", "ghu_", "gho_", "ghr_"]
                    .iter()
                    .any(|prefix| s.starts_with(prefix)) =>
        {
            s
        }
        None if h.version > 0 => {
            st.vault
                .decrypt(aad(&id, h.version).as_bytes(), &h.ciphertext)
                .await?
        }
        _ => {
            return Err(AppError::BadRequest(
                "Use a separate 32–128 character random ASCII secret without spaces".into(),
            ));
        }
    };
    let version = h.version + 1;
    let label = aad(&id, version);
    let ciphertext = st.vault.encrypt(label.as_bytes(), &secret).await?;
    // Domain-separated, keyed fingerprint prevents reusing a signing secret
    // on another account. The database alone cannot test secret guesses.
    let master = st.vault.copy_key().await?;
    let mut hasher = blake3::Hasher::new_keyed(&master);
    hasher
        .update(b"opslink:github-webhook-fingerprint:v1\0")
        .update(secret.as_bytes());
    let fingerprint = hasher.finalize().to_hex().to_string();
    drop(master);
    let background = if input.enabled && input.unattended.unwrap_or(h.background.is_some()) {
        let grant = unattended::seal_github_grant(
            &st,
            "webhook",
            &id,
            &id,
            &label,
            &ciphertext,
            "",
            &secret,
        )
        .await?;
        Some(serde_json::to_string(&Background {
            generation: grant.generation,
            binding: grant.binding,
            sealed: grant.sealed,
        })?)
    } else {
        None
    };
    drop(secret);
    let account = id.clone();
    let actor = auth.clone();
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            verify_session(&tx, &actor)?;
            require_github_owner(&tx,&account,&actor.session.identity.username)?;
            let current = load(&tx, &account)?;
            if current.version != h.version || current.account_version != h.account_version || current.disabled != h.disabled {
                return Err(changed());
            }
            if tx.prepare("SELECT 1 FROM github_webhooks WHERE secret_fingerprint=?1 AND account_id<>?2 UNION ALL SELECT 1 FROM github_apps WHERE webhook_fingerprint=?1")?.exists(params![fingerprint, account])? {
                return Err(AppError::Conflict("Use a separate secret for each GitHub account".into()));
            }
            tx.execute(
                "INSERT INTO github_webhooks(account_id,version,enabled,events_json,ciphertext,secret_fingerprint,background)
             VALUES(?,?,?,?,?,?,?) ON CONFLICT(account_id) DO UPDATE SET version=excluded.version,
             enabled=excluded.enabled,events_json=excluded.events_json,ciphertext=excluded.ciphertext,
             secret_fingerprint=excluded.secret_fingerprint,background=excluded.background,updated_at=unixepoch()",
                params![account, version, input.enabled, serde_json::to_string(&input.events)?, ciphertext, fingerprint, background],
            )?;
            let action = if input.enabled { "github.webhook.configure" } else { "github.webhook.disable" };
            tx.execute("INSERT INTO jobs(kind,target,actor,finished,status) VALUES(?,?,?,unixepoch(),'success')", params![action, account, actor.session.identity.username])?;
            crate::api::client_api::github::operations::audit(&tx, &account, &actor.session.identity.username, action, &account, "success", &Uuid::new_v4().to_string(), json!({"version":version,"unattended":background.is_some()}))?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    status(State(st), Path(id), auth).await
}

fn invalid() -> AppError {
    AppError::BadRequest("Invalid GitHub delivery".into())
}

fn unauthorized() -> AppError {
    AppError::Unauthorized("Webhook authentication failed".into())
}

fn unavailable() -> AppError {
    AppError::Structured {
        status: StatusCode::SERVICE_UNAVAILABLE,
        code: "WEBHOOK_UNAVAILABLE".into(),
        message: "Webhook temporarily unavailable, redeliver later".into(),
        details: Value::Null,
    }
}

async fn signing_secret(st: &AppState, id: &str, h: &Hook) -> AppResult<Zeroizing<String>> {
    let label = aad(id, h.version);
    match st.vault.decrypt(label.as_bytes(), &h.ciphertext).await {
        Ok(secret) => Ok(secret),
        Err(AppError::VaultLocked) => {
            let grant: Background =
                serde_json::from_str(h.background.as_deref().ok_or_else(unavailable)?)
                    .map_err(|_| unavailable())?;
            unattended::open_github_grant(
                st,
                "webhook",
                id,
                id,
                &label,
                &h.ciphertext,
                "",
                &grant.generation,
                &grant.binding,
                &grant.sealed,
            )
            .await
            .map_err(|_| unavailable())
        }
        Err(_) => Err(unavailable()),
    }
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn signature(headers: &HeaderMap) -> AppResult<[u8; 32]> {
    let data = header(headers, "x-hub-signature-256")
        .and_then(|s| s.strip_prefix("sha256="))
        .ok_or_else(unauthorized)?;
    let mut raw = [0; 32];
    hex::decode_to_slice(data, &mut raw).map_err(|_| unauthorized())?;
    Ok(raw)
}

// Only deserialize fields used by the local projection. Commits, diffs,
// comments, logs, release bodies, URLs and arbitrary sender data are skipped.
#[derive(Deserialize, Default)]
struct Payload {
    action: Option<String>,
    installation: Option<Installation>,
    repositories_added: Option<Vec<serde::de::IgnoredAny>>,
    repositories_removed: Option<Vec<serde::de::IgnoredAny>>,
    sender: Option<Sender>,
    repository: Option<Repository>,
    r#ref: Option<String>,
    after: Option<String>,
    pull_request: Option<Change>,
    issue: Option<Change>,
    comment: Option<Change>,
    workflow_run: Option<Change>,
    workflow_job: Option<Change>,
    release: Option<Change>,
    zen: Option<String>,
}
#[derive(Deserialize)]
struct Sender {
    login: String,
}
#[derive(Deserialize)]
struct Repository {
    full_name: String,
}
#[derive(Deserialize)]
struct Installation {
    id: i64,
    app_id: Option<i64>,
}
#[derive(Deserialize)]
struct Change {
    id: Option<i64>,
    number: Option<i64>,
    run_id: Option<i64>,
    head_sha: Option<String>,
    head_branch: Option<String>,
    head: Option<Head>,
    tag_name: Option<String>,
}
#[derive(Deserialize)]
struct Head {
    r#ref: String,
    sha: String,
}

#[derive(Serialize, Deserialize, Default)]
struct Summary {
    action: Option<String>,
    repository: Option<String>,
    r#ref: Option<String>,
    revision: Option<String>,
    number: Option<i64>,
    workflow_run_id: Option<i64>,
    actor: Option<String>,
}

fn bounded(s: String, max: usize) -> AppResult<String> {
    if s.is_empty()
        || s.len() > max
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
        || redact_sensitive(&s) != s
    {
        return Err(invalid());
    }
    Ok(s)
}

fn positive(n: Option<i64>) -> AppResult<i64> {
    n.filter(|v| *v > 0).ok_or_else(invalid)
}

fn revision(sha: Option<String>) -> AppResult<String> {
    sha.filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(invalid)
}

fn summarize(h: &Hook, event: &str, p: Payload) -> AppResult<(Summary, bool)> {
    if let Some(expected) = h.installation {
        if expected <= 0 {
            return Err(unauthorized());
        }
        if let Some(installation) = p.installation.as_ref() {
            if installation.id != expected
                || installation
                    .app_id
                    .is_some_and(|id| h.app_id.as_deref() != Some(&id.to_string()))
            {
                return Err(unauthorized());
            }
        } else if event != "ping" {
            return Err(unauthorized());
        }
    }
    let mut s = Summary::default();
    if event == "ping" {
        if p.zen.is_none() {
            return Err(invalid());
        }
        return Ok((s, false));
    }
    // Security-critical events are independent of the display subscription.
    // Never trust an unsigned event header alone to suspend an installation.
    if matches!(event, "installation" | "installation_repositories") {
        if h.installation.is_none() || p.repository.is_some() {
            return Err(unauthorized());
        }
        let action = bounded(p.action.ok_or_else(invalid)?, 64)?;
        // An ordinary organization event can also have action=deleted and
        // installation.id. Require the signed application identity or a signed
        // repository delta. Changing the unsigned event name between the two
        // installation event types must not opt out of the security action.
        let delta = match action.as_str() {
            "added" => p.repositories_added.is_some(),
            "removed" => p.repositories_removed.is_some(),
            _ => false,
        };
        if !delta && p.installation.is_none_or(|i| i.app_id.is_none()) {
            return Err(invalid());
        }
        let revoke = matches!(
            action.as_str(),
            "deleted"
                | "suspend"
                | "suspended"
                | "added"
                | "removed"
                | "permissions_changed"
                | "new_permissions_accepted"
        );
        s.action = Some(action);
        return Ok((s, revoke));
    }
    let repo = bounded(p.repository.ok_or_else(invalid)?.full_name, 150)?;
    if !repo
        .split_once('/')
        .is_some_and(|(owner, name)| !owner.is_empty() && !name.is_empty() && !name.contains('/'))
        || !repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._/".contains(&b))
    {
        return Err(invalid());
    }
    s.repository = Some(repo);
    s.actor = p.sender.map(|v| bounded(v.login, 100)).transpose()?;
    if event != "push" {
        s.action = Some(bounded(p.action.ok_or_else(invalid)?, 64)?);
    }
    match event {
        "push" => {
            let name = bounded(p.r#ref.ok_or_else(invalid)?, 255)?;
            if !name.starts_with("refs/heads/") && !name.starts_with("refs/tags/") {
                return Err(invalid());
            }
            s.r#ref = Some(name);
            s.revision = Some(revision(p.after)?);
        }
        "pull_request" => {
            let pr = p.pull_request.ok_or_else(invalid)?;
            s.number = Some(positive(pr.number)?);
            let head = pr.head.ok_or_else(invalid)?;
            s.r#ref = Some(bounded(head.r#ref, 255)?);
            s.revision = Some(revision(Some(head.sha))?);
        }
        "issues" | "issue_comment" => {
            if (event == "issue_comment") != p.comment.is_some() {
                return Err(invalid());
            }
            s.number = Some(positive(p.issue.ok_or_else(invalid)?.number)?);
        }
        "release" => {
            s.r#ref = Some(bounded(
                p.release.and_then(|r| r.tag_name).ok_or_else(invalid)?,
                255,
            )?);
        }
        "workflow_run" | "workflow_job" => {
            let (run, id) = if event == "workflow_run" {
                let run = p.workflow_run.ok_or_else(invalid)?;
                let id = positive(run.id)?;
                (run, id)
            } else {
                let job = p.workflow_job.ok_or_else(invalid)?;
                let id = positive(job.run_id)?;
                (job, id)
            };
            s.workflow_run_id = Some(id);
            s.revision = Some(revision(run.head_sha)?);
            s.r#ref = run.head_branch.map(|v| bounded(v, 255)).transpose()?;
        }
        _ => return Err(invalid()),
    }
    Ok((s, false))
}

struct Incoming {
    sig: [u8;32],
    event: String,
    delivery: String,
    raw: axum::body::Bytes,
}

async fn incoming(request: Request) -> AppResult<Incoming> {
    let (parts, body) = request.into_parts();
    let headers = &parts.headers;
    let sig = signature(headers)?;
    if !header(headers, "content-type").is_some_and(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
    {
        return Err(invalid());
    }
    let delivery = header(headers, "x-github-delivery")
        .filter(|s| s.len() == 36)
        .and_then(|s| Uuid::parse_str(s).ok())
        .filter(|v| !v.is_nil())
        .ok_or_else(invalid)?
        .to_string();
    let event = header(headers, "x-github-event")
        .filter(|s| *s == "ping" || EVENTS.contains(s))
        .ok_or_else(invalid)?
        .to_owned();
    let raw = tokio::time::timeout(Duration::from_secs(8), to_bytes(body, BODY_LIMIT))
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| AppError::Structured {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "WEBHOOK_BODY_LIMIT".into(),
            message: "Webhook exceeds 1 MiB limit".into(),
            details: Value::Null,
        })?;
    Ok(Incoming{sig,event,delivery,raw})
}

// GitHub assigns an App ID after manifest creation. The unsigned target
// header can select a candidate secret only. Both routes require HMAC and
// signed installation identity before touching an account.
async fn manifest_delivery(
    st: State<AppState>, request: Request,
) -> AppResult<Json<Value>> {
    let id=header(request.headers(),"x-github-hook-installation-target-id").ok_or_else(unauthorized)?.to_owned();
    app_delivery(st,Path(id),request).await
}

async fn app_delivery(State(st): State<AppState>,Path(app): Path<String>,request: Request)->AppResult<Json<Value>> {
    let _permit=INGRESS.try_acquire().map_err(|_|unavailable())?;
    if !app.parse::<i64>().is_ok_and(|n|n>0 && n.to_string()==app) ||
        header(request.headers(),"x-github-hook-installation-target-id").is_some_and(|id|id!=app) {
        return Err(unauthorized());
    }
    let Incoming{sig,event,delivery,raw}=incoming(request).await?;
    let id=app.clone();
    let (cipher,version)=st.db.with_conn(move|c|{
        c.query_row("SELECT webhook_cipher,version FROM github_apps WHERE app_id=? AND webhook_configured=1",
            [id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?))).optional()?.ok_or_else(unauthorized)
    }).await?;
    let secret=st.vault.decrypt(crate::api::catalog::hook_aad(&app).as_bytes(),&cipher).await.map_err(|_|unavailable())?;
    hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256,secret.as_bytes()),&raw,&sig).map_err(|_|unauthorized())?;
    drop(secret);
    let payload:Payload=serde_json::from_slice(&raw).map_err(|_|invalid())?;
    let installation=payload.installation.as_ref().map(|v|v.id);
    if event!="ping" && installation.is_none() {return Err(unauthorized())}
    let (_,revoke)=summarize(&Hook{installation,app_id:Some(app.clone()),..Default::default()},&event,payload)?;
    let digest=blake3::hash(&raw).to_hex().to_string();
    let (duplicate,affected)=st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        if !tx.prepare("SELECT 1 FROM github_apps WHERE app_id=? AND version=? AND webhook_cipher=?")?
            .exists(params![app,version,cipher])? { return Err(unauthorized()) }
        if let Some(exact)=tx.query_row("SELECT delivery_id=?2 AND body_hash=?3 AND event=?4 FROM github_app_deliveries
            WHERE app_id=?1 AND (delivery_id=?2 OR body_hash=?3) LIMIT 1",
            params![app,delivery,digest,event], |r|r.get::<_,bool>(0)).optional()?{
            if exact {return Ok((true,vec![]))}
            return Err(AppError::Conflict("Conflicting GitHub App delivery".into()))
        }
        tx.execute("INSERT INTO github_app_deliveries(app_id,delivery_id,body_hash,event,installation_id)
            VALUES(?,?,?,?,?)",params![app,delivery,digest,event,installation])?;
        let mut affected=Vec::new();
        if revoke {
            affected=tx.prepare("SELECT account_id FROM github_account_meta WHERE auth_kind='github_app'
                AND app_id=? AND installation_id=?")?.query_map(params![app,installation], |r|r.get::<_,String>(0))?.collect::<Result<_,_>>()?;
            for account in &affected {
                suspend_account(&tx,account,"github-app-webhook")?;
                tx.execute("DELETE FROM access_key_github_grants WHERE account_id=?", [account])?;
            }
        }
        tx.commit()?;
        Ok((false,affected))
    }).await?;
    for account in affected {github_forget_tokens(&st,&account).await;}
    Ok(Json(json!({"ok":true,"duplicate":duplicate})))
}

async fn receive(
    State(st): State<AppState>,
    Path(id): Path<String>,
    request: Request,
) -> AppResult<Json<Value>> {
    let _permit = INGRESS.try_acquire().map_err(|_| unavailable())?;
    if id.len()>160 {return Err(invalid())}
    let Incoming{sig,event,delivery,raw}=incoming(request).await?;
    let account = id.clone();
    let h = st
        .db
        .with_conn(move |c| load(c, &account))
        .await
        .map_err(|e| match e {
            AppError::NotFound(_) => unauthorized(),
            _ => unavailable(),
        })?;
    if !h.enabled {
        return Err(unauthorized());
    }
    let secret = signing_secret(&st, &id, &h).await?;
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
        &raw,
        &sig,
    )
    .map_err(|_| unauthorized())?;
    drop(secret);
    let (summary, revoke) = summarize(
        &h,
        &event,
        serde_json::from_slice(&raw).map_err(|_| invalid())?,
    )?;
    let digest = blake3::hash(&raw).to_hex().to_string();
    let account = id.clone();
    let duplicate = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            let current = load(&tx, &account)?;
            if !current.enabled || current.version != h.version || current.ciphertext != h.ciphertext {
                return Err(unauthorized());
            }
            if let Some(exact) = tx
                .query_row(
                    "SELECT delivery_id=?2 AND body_hash=?3 AND event=?4 FROM github_deliveries
             WHERE account_id=?1 AND (delivery_id=?2 OR body_hash=?3) LIMIT 1",
                    params![account, delivery, digest, event],
                    |r| r.get::<_, bool>(0),
                )
                .optional()?
            {
                if exact {
                    return Ok(true);
                }
                return Err(AppError::Conflict("Conflicting GitHub delivery".into()));
            }
            let state = if revoke {
                suspend_account(&tx, &account, "github-webhook")?;
                "processed"
            } else if current.disabled || current.account_version != h.account_version {
                "ignored"
            } else if event == "ping" {
                "processed"
            } else if current.events.contains(&event) {
                "pending"
            } else {
                "ignored"
            };
            // Keep the replay barrier for ignored deliveries, without retaining
            // repository, branch or actor data outside the active subscription.
            let summary = if state == "ignored" { Summary::default() } else { summary };
            tx.execute(
                "INSERT INTO github_deliveries(account_id,account_version,hook_version,delivery_id,body_hash,event,summary,status,processed_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,CASE WHEN ?8!='pending' THEN unixepoch() END)",
                params![account, h.account_version, h.version, delivery, digest, event, serde_json::to_string(&summary)?, state],
            )?;
            tx.commit()?;
            Ok(false)
        })
        .await?;
    if revoke && !duplicate {
        github_forget_tokens(&st, &id).await;
    }
    Ok(Json(json!({"ok":true,"duplicate":duplicate})))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Page {
    before: Option<i64>,
    limit: Option<usize>,
}

async fn events(
    State(st): State<AppState>,
    Path(id): Path<String>,
    auth: UnlockedAuth,
    Query(page): Query<Page>,
) -> AppResult<Json<Value>> {
    let limit = page.limit.unwrap_or(20);
    let before = page.before.unwrap_or(i64::MAX);
    if !(1..=100).contains(&limit) || before <= 0 {
        return Err(AppError::BadRequest("Invalid event page".into()));
    }
    st.db
        .with_conn(move |c| {
            verify_session(c, &auth)?;
            require_github_owner(c,&id,&auth.session.identity.username)?;
            load(c, &id)?;
            let mut q = c.prepare(
                "SELECT id,delivery_id,event,status,attempts,received_at,processed_at,error,summary,service_ids
            FROM github_deliveries WHERE account_id=? AND id<? ORDER BY id DESC LIMIT ?",
            )?;
            let mut rows = q.query(params![id, before, limit + 1])?;
            let mut items = Vec::with_capacity(limit);
            let mut next = None;
            let mut last = None;
            while let Some(row) = rows.next()? {
                if items.len() == limit {
                    next = last;
                    break;
                }
                let summary: Summary = serde_json::from_str(&row.get::<_, String>(8)?)?;
                let services: Vec<String> = serde_json::from_str(&row.get::<_, String>(9)?)?;
                last = Some(row.get::<_, i64>(0)?);
                let mut item = serde_json::to_value(summary)?;
                item["id"] = json!(last);
                item["delivery_id"] = json!(row.get::<_, String>(1)?);
                item["event"] = json!(row.get::<_, String>(2)?);
                item["status"] = json!(row.get::<_, String>(3)?);
                item["attempts"] = json!(row.get::<_, i64>(4)?);
                item["received_at"] = json!(row.get::<_, i64>(5)?);
                item["processed_at"] = json!(row.get::<_, Option<i64>>(6)?);
                item["error"] = json!(row.get::<_, Option<String>>(7)?);
                item["matched_services"] = json!(services.len());
                item["services"] = json!(services);
                items.push(item);
            }
            Ok(Json(json!({"events":items,"next_cursor":next})))
        })
        .await
}

async fn retry(
    State(st): State<AppState>,
    Path((id, event)): Path<(String, i64)>,
    auth: UnlockedAuth,
) -> AppResult<Json<Value>> {
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            verify_session(&tx, &auth)?;
            require_github_owner(&tx,&id,&auth.session.identity.username)?;
            let h = load(&tx, &id)?;
            if !h.enabled || h.disabled {
                return Err(changed());
            }
            let n = tx.execute(
                "UPDATE github_deliveries SET status='pending',next_attempt=unixepoch(),processed_at=NULL,error=NULL
             WHERE id=? AND account_id=? AND status='failed' AND hook_version=? AND account_version=?",
                params![event, id, h.version, h.account_version],
            )?;
            if n != 1 {
                return Err(AppError::Conflict("Only failed events under the current authorization can be retried".into()));
            }
            tx.execute("INSERT INTO jobs(kind,target,actor,finished,status) VALUES('github.webhook.retry',?,?,unixepoch(),'success')", params![format!("{id}:{event}"), auth.session.identity.username])?;
            crate::api::client_api::github::operations::audit(&tx, &id, &auth.session.identity.username, "github.webhook.retry", &id, "success", &Uuid::new_v4().to_string(), json!({"event_id":event}))?;
            tx.commit()?;
            Ok(Json(json!({"ok":true})))
        })
        .await
}

// Link by exact credential and repository. Keep branches case-sensitive and
// never enqueue a release. A manual plan must re-resolve every permission.
fn match_services(c: &Connection, account: &str, raw: &str) -> AppResult<Vec<String>> {
    let s: Summary = serde_json::from_str(raw)?;
    let Some(repo) = s.repository else {
        return Ok(vec![]);
    };
    let bare = s.r#ref.as_deref().map(|r| {
        r.strip_prefix("refs/heads/")
            .or_else(|| r.strip_prefix("refs/tags/"))
            .unwrap_or(r)
    });
    let mut q = c.prepare(
        "SELECT id FROM project_services WHERE key_id=?1 AND repo=?2 COLLATE NOCASE
        AND (?3 IS NULL OR git_ref=?3 OR git_ref=?4 OR git_ref=?5) ORDER BY id LIMIT 101",
    )?;
    let ids = q
        .query_map(params![account, repo, s.r#ref, bare, s.revision], |r| {
            r.get::<_, String>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if ids.len() > 100 || ids.iter().any(|s| s.len() > 64) {
        return Err(AppError::Conflict("Too many service matches".into()));
    }
    Ok(ids)
}

fn process_due(c: &Connection) -> AppResult<()> {
    // No externally visible side effects or leases. A crash rolls back the
    // whole transition and the next process sees the same pending record.
    let tx = c.unchecked_transaction()?;
    let due = tx
        .prepare(
            "SELECT d.id,d.account_id,d.summary,d.attempts,
        w.enabled AND w.version=d.hook_version AND k.version=d.account_version AND m.disabled_at IS NULL
        FROM github_deliveries d JOIN github_webhooks w ON w.account_id=d.account_id
        JOIN project_keys k ON k.id=d.account_id LEFT JOIN github_account_meta m ON m.account_id=d.account_id
        WHERE d.status='pending' AND d.next_attempt<=unixepoch() ORDER BY d.next_attempt,d.id LIMIT 32",
        )?
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, bool>(4)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    for (id, account, summary, attempts, active) in due {
        let (state, error, ids) = if !active {
            ("ignored", Some("authorization_changed"), vec![])
        } else {
            match match_services(&tx, &account, &summary) {
                Ok(ids) => ("processed", None, ids),
                Err(_) if attempts < 2 => ("pending", Some("link_failed"), vec![]),
                Err(_) => ("failed", Some("link_failed"), vec![]),
            }
        };
        tx.execute(
            "UPDATE github_deliveries SET status=?1,attempts=attempts+1,error=?2,service_ids=?3,
            next_attempt=unixepoch()+?4,processed_at=CASE WHEN ?1!='pending' THEN unixepoch() END
            WHERE id=?5 AND status='pending'",
            params![
                state,
                error,
                serde_json::to_string(&ids)?,
                if attempts == 0 { 5 } else { 30 },
                id
            ],
        )?;
    }
    tx.commit()?;
    Ok(())
}

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        loop {
            if st.db.with_conn(process_due).await.is_err() {
                tracing::warn!(
                    "GitHub event processing unavailable, pending records will be retried"
                );
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Config,
        db::Database,
        security::{
            auth::{AuthSession, SESSION_COOKIE_NAME, hash_session_token},
            identity::{Credentials, lookup},
        },
    };
    use axum::body::Body;
    use axum_extra::extract::cookie::CookieJar;
    use tower::ServiceExt;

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
        st.db
            .with_conn(|c| {
                c.execute_batch(
                    "
                INSERT INTO project_keys(id,kind,label,ciphertext)
                VALUES('a','github','first','a'),('b','github','second','b'),('app-1','github','app','app');
                INSERT INTO jobs(kind,target,actor,status)
                SELECT 'github.account.create',id,'owner321','success' FROM project_keys;
                INSERT INTO github_account_meta(account_id,auth_kind,app_id,installation_id)
                VALUES ('app-1','github_app','33',42);
                INSERT INTO hosts(id,name,hostname,username,auth_type,created_at,updated_at)
                VALUES ('host','host','127.0.0.1','test','password','','');
                INSERT INTO projects(id,name) VALUES('p','local');
                INSERT INTO project_environments(id,project_id,name) VALUES('e','p','dev');
                INSERT INTO project_services(id,name,environment_id,host_id,repo,git_ref,key_id,manifest,action)
                VALUES ('matched','demo','e','host','Owner/Repo','main','a','','pull'),
                       ('wrong-account','other','e','host','owner/repo','main','b','','pull'),
                       ('wrong-branch','case','e','host','owner/repo','MAIN','a','','pull');
            ",
                )?;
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

    #[tokio::test]
    async fn github_app_delivery_authentication_and_replay() -> AppResult<()> {
        let (_dir,st,_auth)=fixture().await?;
        let key="example-independent-hook-secret-0001";
        let cipher=st.vault.encrypt(crate::api::catalog::hook_aad("33").as_bytes(),key).await?;
        st.db.with_conn(move|c| {
            c.execute("INSERT INTO github_apps(app_id,client_id,slug,creator,visibility,permissions,secret,
                webhook_cipher,webhook_fingerprint,webhook_configured)
                VALUES('33','client-1','fixture','owner321','private','{}','unused',?,'fp',1)",[cipher])?;
            Ok(())
        }).await?;
        let delivery=Uuid::new_v4().to_string();
        let call=|secret:&str,app_id:i64| {
            let raw=json!({"action":"deleted","installation":{"id":42,"app_id":app_id}}).to_string();
            let mut r=request("ignored",secret,"installation",&delivery,&raw);
            *r.uri_mut()="/projects/github/apps/33/webhook".parse().unwrap();
            r
        };
        assert_eq!(send(&st,call("wrong",33)).await,StatusCode::UNAUTHORIZED);
        assert_eq!(send(&st,call(key,44)).await,StatusCode::UNAUTHORIZED);
        assert_eq!(send(&st,call(key,33)).await,StatusCode::OK);
        let mut retry=call(key,33);
        *retry.uri_mut()="/projects/github/webhook".parse().unwrap();
        retry.headers_mut().insert("x-github-hook-installation-target-id","33".parse().unwrap());
        assert_eq!(send(&st,retry).await,StatusCode::OK);
        st.db.with_conn(|c|{
            assert_eq!(c.query_row("SELECT count(*) FROM github_app_deliveries",[],|r|r.get::<_,i64>(0))?,1);
            assert_eq!(c.query_row("SELECT account_id FROM github_account_meta WHERE disabled_at IS NOT NULL",[],|r|r.get::<_,String>(0))?,"app-1");
            Ok(())
        }).await
    }
    async fn setup(
        st: &AppState,
        auth: &UnlockedAuth,
        id: &str,
        secret: &str,
        version: i64,
        background: bool,
    ) -> AppResult<Value> {
        let settings = Settings {
            version,
            enabled: true,
            secret: Some(secret.into()),
            events: vec!["push".into()],
            unattended: Some(background),
        };
        let result = configure(
            State(st.clone()),
            Path(id.into()),
            auth.clone(),
            Ok(Json(settings)),
        )
        .await?
        .0;
        assert!(!result.to_string().contains(secret));
        Ok(result)
    }

    fn request(id: &str, secret: &str, event: &str, delivery: &str, raw: &str) -> Request {
        let tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
            raw.as_bytes(),
        );
        Request::post(format!("/github/webhooks/{id}"))
            .header("content-type", "application/json")
            .header("x-github-delivery", delivery)
            .header("x-github-event", event)
            .header(
                "x-hub-signature-256",
                format!("sha256={}", hex::encode(tag.as_ref())),
            )
            .body(Body::from(raw.to_owned()))
            .unwrap()
    }

    fn push() -> String {
        json!({"ref":"refs/heads/main","after":"a".repeat(40),
            "sender":{"login":"alice"},"repository":{"full_name":"owner/repo"},
            "commits":[{"message":"must-not-persist"}]
        })
        .to_string()
    }

    async fn send(st: &AppState, request: Request) -> StatusCode {
        routes()
            .with_state(st.clone())
            .oneshot(request)
            .await
            .unwrap()
            .status()
    }

    async fn page(
        st: &AppState,
        auth: &UnlockedAuth,
        id: &str,
        before: Option<i64>,
    ) -> AppResult<Value> {
        Ok(events(
            State(st.clone()),
            Path(id.into()),
            auth.clone(),
            Query(Page {
                limit: Some(1),
                before,
            }),
        )
        .await?
        .0)
    }

    #[test]
    fn github_projection_checks_event_shape_and_strips_untrusted_content() -> AppResult<()> {
        let hook = Hook::default();
        let sha = "1".repeat(40);
        for (event, fields) in [
            ("issues", json!({"issue":{"number":5}})),
            (
                "issue_comment",
                json!({"issue":{"number":5},"comment":{"body":"private"}}),
            ),
            (
                "workflow_run",
                json!({"workflow_run":{"id":9,"head_sha":sha,"head_branch":"main"}}),
            ),
            (
                "workflow_job",
                json!({"workflow_job":{"run_id":9,"head_sha":sha,"head_branch":"main"}}),
            ),
            (
                "pull_request",
                json!({"pull_request":{"number":5,"head":{"ref":"main","sha":sha}}}),
            ),
            (
                "release",
                json!({"release":{"tag_name":"v1","body":"private"}}),
            ),
        ] {
            let mut body = fields;
            body["action"] = json!("created");
            body["repository"] = json!({"full_name":"owner/repo"});
            body["sender"] = json!({"login":"alice","email":"private"});
            let (summary, revoke) = summarize(&hook, event, serde_json::from_value(body.clone())?)?;
            assert!(!revoke);
            assert!(!serde_json::to_string(&summary)?.contains("private"));
            assert_eq!(summary.repository.as_deref(), Some("owner/repo"));
            if event.starts_with("workflow_") {
                assert_eq!(summary.workflow_run_id, Some(9));
                assert_eq!(summary.revision.as_ref(), Some(&sha));
            }
            if event.starts_with("issue") || event == "pull_request" {
                assert_eq!(summary.number, Some(5));
            }
            assert!(summarize(&hook, "push", serde_json::from_value(body)?).is_err());
        }
        let app = Hook {
            installation: Some(42),
            app_id: Some("33".into()),
            ..Default::default()
        };
        for action in [
            "deleted",
            "suspend",
            "permissions_changed",
            "new_permissions_accepted",
        ] {
            let lifecycle = json!({"action":action,"installation":{"id":42,"app_id":33}});
            assert!(
                summarize(
                    &app,
                    "installation",
                    serde_json::from_value(lifecycle.clone())?
                )?
                .1
            );
            assert!(summarize(&hook, "installation", serde_json::from_value(lifecycle)?).is_err());
        }
        let added = json!({"action":"added","installation":{"id":42,"app_id":33}});
        assert!(summarize(&app, "installation", serde_json::from_value(added.clone())?)?.1);
        let relabeled =
            json!({"action":"deleted","installation":{"id":42},"organization":{"id":12}});
        assert!(summarize(&app, "installation", serde_json::from_value(relabeled)?).is_err());
        assert!(
            summarize(
                &app,
                "installation_repositories",
                serde_json::from_value(added)?
            )?
            .1
        );
        Ok(())
    }

    #[tokio::test]
    async fn github_v31_inbox_and_inventory_schema_smoke() -> AppResult<()> {
        Database::open_in_memory()?
            .with_conn(|c| {
                c.execute_batch(
                    "
                INSERT INTO project_keys(id,kind,label,ciphertext) VALUES ('gh','github','test','encrypted');
                INSERT INTO github_webhooks(account_id,version,enabled,events_json,ciphertext,secret_fingerprint)
                    VALUES('gh',1,1,'[]','encrypted','fingerprint');
                INSERT INTO github_repo_sync(account_id,account_version,automatic) VALUES('gh',1,1);
                INSERT INTO github_repo_cache(account_id,repo_id,page,full_name,private,summary)
                    VALUES('gh',1,1,'team/repo',1,'{}');
            ",
                )?;
                let insert = "INSERT INTO github_deliveries(account_id,account_version,hook_version,delivery_id,
                body_hash,event,summary,status) VALUES('gh',1,1,?,?,'push',?,'pending')";
                c.execute(insert, ["first", "digest", "{}"])?;
                assert!(c.execute(insert, ["first", "other", "{}"]).is_err());
                assert!(c.execute(insert, ["other", "digest", "{}"]).is_err());
                assert!(c.execute(insert, ["other", "other", &"x".repeat(2049)]).is_err());
                c.execute("UPDATE project_keys SET version=version+1 WHERE id='gh'", [])?;
                assert!(!c.prepare("SELECT 1 FROM github_repo_sync")?.exists([])?);
                assert!(!c.prepare("SELECT 1 FROM github_repo_cache")?.exists([])?);
                // Credential rotation invalidates inventory but preserves the replay barrier.
                assert!(c.prepare("SELECT 1 FROM github_deliveries")?.exists([])?);
                c.execute("DELETE FROM project_keys WHERE id='gh'", [])?;
                assert!(!c.prepare("SELECT 1 FROM github_webhooks")?.exists([])?);
                assert!(!c.prepare("SELECT 1 FROM github_deliveries")?.exists([])?);
                assert!(!c.prepare("PRAGMA foreign_key_check")?.exists([])?);
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn github_raw_hmac_cookie_free_replay_rotation_and_account_isolation() -> AppResult<()> {
        let (_dir, st, auth) = fixture().await?;
        let secret = Uuid::new_v4().simple().to_string();
        let other = Uuid::new_v4().simple().to_string();
        assert_eq!(
            setup(&st, &auth, "a", &secret, 0, false).await?["version"],
            1
        );
        assert!(setup(&st, &auth, "b", &secret, 0, false).await.is_err());
        setup(&st, &auth, "b", &other, 0, false).await?;
        let delivery = Uuid::new_v4().to_string();
        let raw = push();
        let make = || request("a", &secret, "push", &delivery, &raw);
        let mut tampered = make();
        *tampered.body_mut() = Body::from(format!("{raw}\n"));
        assert_eq!(send(&st, tampered).await, StatusCode::UNAUTHORIZED);
        let mut dup = make();
        dup.headers_mut()
            .append("x-hub-signature-256", "sha256=00".parse().unwrap());
        assert_eq!(send(&st, dup).await, StatusCode::UNAUTHORIZED);
        assert_eq!(
            send(&st, request("b", &secret, "push", &delivery, &raw)).await,
            StatusCode::UNAUTHORIZED
        );
        let mut large = make();
        *large.body_mut() = Body::from(vec![0; BODY_LIMIT + 1]);
        assert_eq!(send(&st, large).await, StatusCode::PAYLOAD_TOO_LARGE);
        let (one, two) = tokio::join!(send(&st, make()), send(&st, make()));
        assert_eq!((one, two), (StatusCode::OK, StatusCode::OK));
        assert_eq!(
            send(
                &st,
                request("a", &secret, "push", &Uuid::new_v4().to_string(), &raw)
            )
            .await,
            StatusCode::CONFLICT
        );
        assert_eq!(
            send(
                &st,
                request("a", &secret, "push", &delivery, &format!("{raw} "))
            )
            .await,
            StatusCode::CONFLICT
        );
        st.db.with_conn(process_due).await?;
        let first = page(&st, &auth, "a", None).await?;
        assert_eq!(first["events"][0]["services"], json!(["matched"]));
        assert_eq!(first["events"][0]["ref"], "refs/heads/main");
        assert_eq!(first["events"][0]["attempts"], 1);
        assert_eq!(first["next_cursor"], Value::Null);
        assert!(!first.to_string().contains("must-not-persist"));
        assert_eq!(page(&st, &auth, "b", None).await?["events"], json!([]));
        assert_eq!(
            send(
                &st,
                Request::get("/github/accounts/a/events")
                    .body(Body::empty())
                    .unwrap()
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
        let new_secret = Uuid::new_v4().simple().to_string();
        assert!(setup(&st, &auth, "a", &new_secret, 0, false).await.is_err());
        setup(&st, &auth, "a", &new_secret, 1, false).await?;
        assert_eq!(send(&st, make()).await, StatusCode::UNAUTHORIZED);
        st.db
            .with_conn(move |c| {
                let h = load(c, "a")?;
                assert!(!h.ciphertext.contains(&new_secret));
                assert!(!c.prepare("SELECT 1 FROM project_releases")?.exists([])?);
                assert!(
                    !c.prepare(
                        "SELECT 1 FROM github_deliveries WHERE summary LIKE '%must-not-persist%'"
                    )?
                    .exists([])?
                );
                Ok(())
            })
            .await?;
        st.vault.lock().await;
        assert_eq!(send(&st, make()).await, StatusCode::SERVICE_UNAVAILABLE);
        Ok(())
    }

    #[tokio::test]
    async fn github_installation_loss_suspends_synchronously_outside_subscription() -> AppResult<()>
    {
        let (_dir, st, auth) = fixture().await?;
        let secret = Uuid::new_v4().simple().to_string();
        setup(&st, &auth, "app-1", &secret, 0, false).await?;
        let delivery = Uuid::new_v4().to_string();
        let make = |installation, app| {
            request(
                "app-1",
                &secret,
                "installation_repositories",
                &delivery,
                &json!({"action":"removed","installation":{"id":installation,"app_id":app},
                    "repositories_removed":[{"id":4}]})
                .to_string(),
            )
        };
        assert_eq!(send(&st, make(43, 33)).await, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&st, make(42, 34)).await, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&st, make(42, 33)).await, StatusCode::OK);
        assert_eq!(send(&st, make(42, 33)).await, StatusCode::OK);
        st.db
            .with_conn(|c| {
                let h = load(c, "app-1")?;
                assert!(h.disabled);
                assert_eq!(h.account_version, 2);
                assert!(!load(c, "a")?.disabled);
                Ok(())
            })
            .await?;
        let page = page(&st, &auth, "app-1", None).await?;
        assert_eq!(page["events"][0]["status"], "processed");
        assert_eq!(page["next_cursor"], Value::Null);
        Ok(())
    }

    #[tokio::test]
    async fn github_retry_recovers_once_and_never_links_stale_authorization() -> AppResult<()> {
        let (_dir, st, auth) = fixture().await?;
        let secret = Uuid::new_v4().simple().to_string();
        setup(&st, &auth, "a", &secret, 0, false).await?;
        let make = |raw: &str| request("a", &secret, "push", &Uuid::new_v4().to_string(), raw);
        assert_eq!(send(&st, make(&push())).await, StatusCode::OK);
        st.db
            .with_conn(|c| {
                c.execute_batch(
                    "
                WITH RECURSIVE seq(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM seq WHERE x<100)
                INSERT INTO project_services(id,name,environment_id,host_id,repo,git_ref,key_id,manifest,action)
                SELECT 'test-'||x, 'service-'||x,'e','host','owner/repo','main','a','','pull' FROM seq;",
                )?;
                for _ in 0..3 {
                    c.execute("UPDATE github_deliveries SET next_attempt=0", [])?;
                    process_due(c)?;
                }
                c.execute("DELETE FROM project_services WHERE id LIKE 'test-%'", [])?;
                Ok(())
            })
            .await?;
        let failed = page(&st, &auth, "a", None).await?;
        let event = &failed["events"][0];
        assert_eq!(event["status"], "failed");
        assert_eq!(event["attempts"], 3);
        let key = event["id"].as_i64().unwrap();
        let retry_for = |account: &str| {
            retry(
                State(st.clone()),
                Path((account.to_string(), key)),
                auth.clone(),
            )
        };
        assert!(retry_for("b").await.is_err());
        assert!(retry_for("a").await.is_ok());
        assert!(retry_for("a").await.is_err());
        st.db.with_conn(process_due).await?;
        assert_eq!(
            send(&st, make(&format!("{} ", push()))).await,
            StatusCode::OK
        );
        st.db
            .with_conn(|c| {
                c.execute("UPDATE project_keys SET version=version+1 WHERE id='a'", [])?;
                process_due(c)
            })
            .await?;
        let recent = page(&st, &auth, "a", None).await?;
        assert_eq!(recent["events"][0]["status"], "ignored");
        assert_eq!(recent["events"][0]["services"], json!([]));
        let previous = page(&st, &auth, "a", recent["next_cursor"].as_i64()).await?;
        assert_eq!(previous["events"][0]["services"], json!(["matched"]));
        assert_eq!(previous["events"][0]["attempts"], 4);
        assert_eq!(previous["next_cursor"], Value::Null);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn github_locked_ingress_requires_explicit_account_bound_delegation() -> AppResult<()> {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, st, auth) = fixture().await?;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("root");
        std::fs::write(&file, rand::random::<[u8; 32]>()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _guard = unattended::lock_test_key_file(file).await;
        let secret = Uuid::new_v4().simple().to_string();
        setup(&st, &auth, "a", &secret, 0, true).await?;
        st.vault.lock().await;
        let make = || request("a", &secret, "push", &Uuid::new_v4().to_string(), &push());
        assert_eq!(send(&st, make()).await, StatusCode::OK);
        assert!(!st.vault.is_unlocked().await);
        st.db
            .with_conn(|c| {
                c.execute(
                    "UPDATE github_webhooks SET ciphertext='tampered' WHERE account_id='a'",
                    [],
                )?;
                Ok(())
            })
            .await?;
        assert_eq!(send(&st, make()).await, StatusCode::SERVICE_UNAVAILABLE);
        Ok(())
    }
}
