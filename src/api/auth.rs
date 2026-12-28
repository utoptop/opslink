pub(crate) mod factors;
mod password;
mod sso;
pub(crate) use password::LoginChallenges;

use crate::security::wrap;
use crate::{
    error::AppResult,
    security::{auth::*, identity::*},
    state::AppState,
};
use axum::{Json, extract::State};
use axum::{
    Router,
    http::StatusCode,
    routing::{get, post},
};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::Cookie;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/activity", post(activity))
        .route("/auth/login/start", post(password::start))
        .route("/auth/login/verify", post(password::verify_code))
        .route("/auth/login/cancel", post(password::cancel))
        .route("/auth/methods", get(factors::methods).post(factors::change))
        .route("/auth/sso/{provider}/start", post(sso::start))
        .route("/auth/sso/{provider}/callback", get(sso::callback))
        .route("/auth/sso/verify", post(sso::verify))
        .route("/auth/sso/cancel", post(sso::cancel))
}

// Browser persistence is opt-in. A short sliding idle window can never
// extend the original absolute session lifetime or reactivate a locked vault.
fn cache_secs(st: &AppState) -> u64 {
    let value = env("OPSLINK_LOGIN_CACHE_SECS").map_or(1800, |s| s.parse::<u64>().unwrap_or(0));
    if value == 0 {
        0
    } else {
        value.clamp(60, 86400).min(st.config.session_ttl_secs)
    }
}

fn login_cookie(raw: String, ttl: u64, secure: bool) -> Cookie<'static> {
    let mut cookie = build_session_cookie(
        raw,
        ttl,
        secure || env("OPSLINK_PUBLIC_URL").is_some_and(|v| v.starts_with("https://")),
    );
    if ttl == 0 {
        cookie.set_max_age(None);
    }
    cookie
}

async fn new_login(st: &AppState, remember: bool) -> AppResult<(String, u64)> {
    let cache = if remember { cache_secs(st) } else { 0 };
    let raw = create_session(
        &st.db,
        if cache == 0 {
            st.config.session_ttl_secs
        } else {
            cache
        },
    )
    .await?;
    if cache != 0 {
        let hash = hash_session_token(&raw);
        st.db
            .with_conn(move |c| {
                c.execute(
                    "UPDATE sessions SET cache_secs=? WHERE token_hash=?",
                    params![cache, hash],
                )?;
                Ok(())
            })
            .await?;
    }
    Ok((raw, cache))
}

async fn activity(
    State(st): State<AppState>,
    session: AuthSession,
    jar: CookieJar,
) -> AppResult<(CookieJar, StatusCode)> {
    if session.identity.role == "admin" {
        if !session.identity.unlocked(&st).await {
            return Err(crate::error::AppError::VaultLocked);
        }
        st.vault.record_activity().await?;
    }
    let cap = st.config.session_ttl_secs.min(315360000) as i64;
    let token = session.token_hash.clone();
    let (ttl,upgrade) = st.db.with_conn(move|c|{
        let missing:bool=c.query_row(
            "SELECT EXISTS(SELECT 1 FROM identities JOIN sso_links USING(username) JOIN users USING(username)
            WHERE token=? AND role='admin' AND disabled=0 AND sso_links.vault_wrap IS NULL)",[&token],|r|r.get(0))?;
        let Some((created,cache))=c.query_row(
            "SELECT created_at,cache_secs FROM sessions WHERE token_hash=? AND cache_secs>0 AND unixepoch(expires_at)>unixepoch()",
            [&token], |r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?))
        ).optional()? else { return Ok((None,missing)); };
        let now=Utc::now();
        let expires=(DateTime::parse_from_rfc3339(&created).map_err(|_|denied())?.with_timezone(&Utc)+Duration::seconds(cap)).min(now+Duration::seconds(cache));
        if expires<=now {return Err(denied())}
        c.execute("UPDATE sessions SET expires_at=? WHERE token_hash=?",params![expires.to_rfc3339(),token])?;
        Ok((Some((expires-now).num_seconds().max(1) as u64),missing))
    }).await?;
    if upgrade
        && wrap::sso::provision(&st, &session.token_hash)
            .await
            .is_err()
    {
        tracing::warn!("SSO migration unavailable. Check sso.key or auth.sso_key");
    }
    let jar = if let Some(ttl) = ttl {
        let raw = jar
            .get(SESSION_COOKIE_NAME)
            .ok_or_else(denied)?
            .value()
            .to_string();
        jar.add(login_cookie(raw, ttl, st.config.secure_cookie))
    } else {
        jar
    };
    Ok((jar, StatusCode::NO_CONTENT))
}

async fn current(st: &AppState, jar: &CookieJar) -> AppResult<Json<Value>> {
    let mut user = None;
    let mut workspace_only = false;
    if let Some(cookie) = jar.get(SESSION_COOKIE_NAME)
        && let Some(hash) = validate_session_token(&st.db, cookie.value()).await?
    {
        if let Ok((identity, restricted)) = lookup_scoped(st, hash).await {
            user = Some(identity);
            workspace_only = restricted;
        }
    }
    let unlocked = match &user {
        Some(id) => id.unlocked(st).await,
        None => false,
    };
    // One coherent metadata snapshot. Login status doesn't need the vault's
    // password hash, KDF salt, or wrapped canary.
    let (migration,is_managed,initialized):(bool,bool,bool)=st.db.with_conn(|c|{
        Ok(c.prepare_cached("SELECT EXISTS(SELECT 1 FROM users WHERE role='admin' AND vault_wrap IS NULL AND disabled=0),
                    EXISTS(SELECT 1 FROM users), EXISTS(SELECT 1 FROM vault_meta WHERE id=1)")?
                    .query_row([],|r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?)
    }).await?;
    let vault = st.vault.status().await;
    Ok(Json(json!({
       "workspace_only":workspace_only,
       "providers":sso::availability(), "login_cache_secs":cache_secs(st),
       "sso_pending":sso::has_pending(st,jar).await?,
       "login_pending":password::has_pending(st,jar).await?,
       "initialized":initialized,"authenticated":user.is_some(),"vault_unlocked":unlocked,
       "idle_timeout_secs":vault.idle_timeout_secs,"seconds_until_auto_lock":if unlocked{vault.seconds_until_auto_lock}else{None},
       "migration":migration,"managed":is_managed,"role":user.as_ref().map(|u|&u.role),"username":user.map(|u|u.username),
       "site_key":env("OPSLINK_TURNSTILE_SITE_KEY"),"require_totp":env("OPSLINK_REQUIRE_TOTP").as_deref()==Some("true")
    })))
}
pub async fn status(
    State(st): State<AppState>,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
) -> AppResult<Json<Value>> {
    let data = current(&st, &jar).await?;
    if data["authenticated"] == true
        && let Some(cookie) = jar.get(SESSION_COOKIE_NAME)
        && let Some(ua) = headers
            .get(axum::http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
    {
        // Store a coarse display label only. Never store raw request headers.
        let browser = [
            ("Edg/", "Edge"),
            ("Firefox/", "Firefox"),
            ("Chrome/", "Chrome"),
            ("Safari/", "Safari"),
        ]
        .into_iter()
        .find_map(|(mark, label)| ua.contains(mark).then_some(label))
        .unwrap_or("Client");
        let os = ["Android", "iPhone", "iPad", "Windows", "Macintosh", "Linux"]
            .into_iter()
            .find(|s| ua.contains(s))
            .unwrap_or("Other");
        let label = format!("{browser} · {os}");
        let token = hash_session_token(cookie.value());
        st.db
            .with_conn(move |c| {
                c.execute(
                    "UPDATE iam_devices SET device=? WHERE token=? AND device='Unknown'",
                    params![label, token],
                )?;
                Ok(())
            })
            .await?;
    }
    Ok(data)
}
pub async fn setup(
    State(st): State<AppState>,
    jar: CookieJar,
    Json(req): Json<Credentials>,
) -> AppResult<(CookieJar, Json<Value>)> {
    static ENROLL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _permit = gate(&req).await?;
    let _lock = ENROLL.lock().await;
    if managed(&st).await? {
        return Err(crate::error::AppError::VaultAlreadyInitialized);
    }
    let (username, hash, otp) = prepare_owner(&st, &req).await?;
    let master = Zeroizing::new(req.master_password);
    if st.db.get_vault_meta().await?.is_some() {
        st.vault.verify_and_unlock(&st.db, master).await?;
    } else {
        st.vault
            .setup(&st.db, Zeroizing::new(req.password.clone()))
            .await?;
    }
    let envelope = wrap::account(&st, &req.password).await?;
    let (raw, ttl) = new_login(&st, req.remember).await?;
    let token = hash_session_token(&raw);
    let epoch = st.vault.epoch().await;
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        if tx.query_row("SELECT EXISTS(SELECT 1 FROM users)",[],|r|r.get::<_,bool>(0))?{return Err(denied())}
        tx.execute("DELETE FROM sessions WHERE token_hash<>?",[&token])?;
        tx.execute("INSERT INTO users(username,role,password,otp,vault_wrap) VALUES(?,'admin',?,?,?)",rusqlite::params![username,hash,otp,envelope])?;
        wrap::retire_legacy(&tx)?;
        tx.execute("INSERT INTO identities(token,username,grant_epoch) VALUES(?,?,?)",rusqlite::params![token,username,epoch])?;
        tx.execute("INSERT INTO jobs(kind,target,actor,status,finished) VALUES('user.enroll',?1,?1,'success',unixepoch())",[username])?;
        tx.commit()?;Ok(())
    }).await?;
    let jar = jar.add(login_cookie(raw, ttl, st.config.secure_cookie));
    Ok((jar.clone(), current(&st, &jar).await?))
}
pub async fn login(
    State(st): State<AppState>,
    jar: CookieJar,
    Json(req): Json<Credentials>,
) -> AppResult<(CookieJar, Json<Value>)> {
    let _permit = gate(&req).await?;
    let checked = check_password(&st, &req).await?;
    let step = login_factor(&st, &checked, &req.otp).await?;
    complete_login(
        &st,
        jar,
        checked,
        req.remember,
        step,
        Zeroizing::new(req.password),
        Zeroizing::new(req.master_password),
    )
    .await
}

async fn complete_login(
    st: &AppState,
    jar: CookieJar,
    checked: CheckedPassword,
    remember: bool,
    step: Option<i64>,
    password: Zeroizing<String>,
    legacy: Zeroizing<String>,
) -> AppResult<(CookieJar, Json<Value>)> {
    let actor = checked.name.clone();
    let (raw, ttl) = new_login(st, remember).await?;
    {
        let hash = hash_session_token(&raw);
        let result = async {
            identify(st, checked, step, hash.clone()).await?;
            let who = lookup(st, hash.clone()).await?;
            if who.role != "admin" {
                return Ok(());
            }
            let name = who.username;
            let user = name.clone();
            let envelope = st
                .db
                .with_conn(move |c| {
                    Ok(c.query_row(
                        "SELECT vault_wrap FROM users WHERE username=?",
                        [user],
                        |r| r.get::<_, Option<String>>(0),
                    )?)
                })
                .await?;
            let wrapped = if let Some(saved) = envelope {
                wrap::open(st, &password, &saved).await?;
                None
            } else {
                // A legacy admin must prove access to the existing encrypted vault once.
                if legacy.is_empty() {
                    return Err(crate::error::AppError::BadRequest(
                        "首次迁移需提供原凭据库主密码".into(),
                    ));
                }
                st.vault.verify_and_unlock(&st.db, legacy).await?;
                Some(wrap::account(st, &password).await?)
            };
            let epoch = st.vault.epoch().await;
            let token = hash.clone();
            st.db
                .with_conn(move |c| {
                    let tx = c.unchecked_transaction()?;
                    if tx.execute(
                        "UPDATE identities SET grant_epoch=? WHERE token=? AND username=?",
                        rusqlite::params![epoch, token, name],
                    )? != 1
                    {
                        return Err(denied());
                    }
                    if let Some(w) = wrapped {
                        if tx.execute(
                            "UPDATE users SET vault_wrap=? WHERE username=? AND vault_wrap IS NULL",
                            rusqlite::params![w, name],
                        )? != 1
                        {
                            return Err(denied());
                        }
                        wrap::retire_legacy(&tx)?;
                    }
                    tx.commit()?;
                    Ok(())
                })
                .await
        }
        .await;
        if let Err(e) = result {
            st.db.delete_session(hash).await?;
            record_login(st, &actor, false).await?;
            return Err(e);
        }
        // A missing deployment key must not lock the owner out of password login.
        if wrap::sso::provision(st, &hash).await.is_err() {
            tracing::warn!("SSO enrollment unavailable. Check sso.key or auth.sso_key");
        }
    }
    record_login(st, &actor, true).await?;
    wake_login(st, &raw).await?;
    if let Some(old) = jar.get(SESSION_COOKIE_NAME) {
        st.db
            .delete_session(hash_session_token(old.value()))
            .await?;
    }
    let jar = password::discard(st, jar).await?;
    let jar = sso::discard(st, jar)
        .await?
        .add(login_cookie(raw, ttl, st.config.secure_cookie));
    let status = current(st, &jar).await?;
    Ok((jar, status))
}
async fn wake_login(st: &AppState, raw: &str) -> AppResult<()> {
    let token_hash = hash_session_token(raw);
    let identity = lookup(st, token_hash.clone()).await?;
    if identity.unlocked(st).await {
        super::runs::wake(
            st.clone(),
            UnlockedAuth {
                session: AuthSession {
                    identity,
                    token_hash,
                },
            },
        );
    }
    Ok(())
}
async fn seal(st: &AppState) {
    st.vault.lock().await;
    st.diag_sessions.close_all().await;
    st.collab_terminals.clear_all().await;
    st.ssh_pool.disconnect_all().await;
    st.ss_tunnels.shutdown_all().await;
}
pub async fn lock(
    State(st): State<AppState>,
    session: AuthSession,
    jar: CookieJar,
) -> AppResult<(CookieJar, Json<Value>)> {
    session.identity.admin()?;
    if session.identity.unlocked(&st).await {
        seal(&st).await;
    }
    // Keep monitoring access in this browser, cancel persistence and
    // discard the grant. Unlocking elsewhere cannot reinstate this session.
    let token = session.token_hash;
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            tx.execute(
                "UPDATE sessions SET cache_secs=0 WHERE token_hash=?",
                [&token],
            )?;
            tx.execute(
                "UPDATE identities SET grant_epoch=NULL WHERE token=?",
                [&token],
            )?;
            tx.execute("DELETE FROM sso_flows WHERE session=?", [&token])?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    let raw = jar
        .get(SESSION_COOKIE_NAME)
        .ok_or_else(denied)?
        .value()
        .to_owned();
    let jar = password::discard(&st, jar).await?;
    let jar = sso::discard(&st, jar)
        .await?
        .add(login_cookie(raw, 0, st.config.secure_cookie));
    let status = current(&st, &jar).await?;
    Ok((jar, status))
}
pub async fn logout(
    State(st): State<AppState>,
    session: AuthSession,
    jar: CookieJar,
) -> AppResult<(CookieJar, Json<Value>)> {
    st.db.delete_session(session.token_hash).await?;
    if session.identity.unlocked(&st).await {
        seal(&st).await;
    }
    let jar = password::discard(&st, jar).await?;
    let jar = sso::discard(&st, jar)
        .await?
        .add(build_clear_cookie(st.config.secure_cookie));
    Ok((jar, current(&st, &CookieJar::new()).await?))
}
