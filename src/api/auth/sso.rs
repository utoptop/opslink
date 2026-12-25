//! Authorization code + S256 PKCE for explicitly linked local accounts.
//! Identity only. No repository authorization, storage or callbacks here.
use super::*;
use crate::error::{AppError, AppResult};
use axum::{
    extract::{Path, Query},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::SameSite;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as URL64};
use rand::Rng;
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

const FLOW: &str = "opslink_sso";
const MFA: &str = "opslink_mfa";
const GOOGLE: &str = "google";
const GITHUB: &str = "github";

struct Provider {
    name: String,
    id: String,
    secret: Zeroizing<String>,
    authorize: &'static str,
    exchange: &'static str,
    redirect: String,
}

fn public_origin(raw: &str) -> Option<String> {
    let url = Url::parse(raw).ok()?;
    if !(url.scheme() == "https"
        || (url.scheme() == "http"
            && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))))
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    Some(url.origin().ascii_serialization())
}

fn config(name: &str) -> Option<Provider> {
    let (prefix, authorize, exchange) = match name {
        GOOGLE => (
            "OPSLINK_GOOGLE",
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://oauth2.googleapis.com/token",
        ),
        GITHUB => (
            "OPSLINK_GITHUB_SSO",
            "https://github.com/login/oauth/authorize",
            "https://github.com/login/oauth/access_token",
        ),
        _ => return None,
    };
    let origin = public_origin(&env("OPSLINK_PUBLIC_URL")?)?;
    Some(Provider {
        name: name.to_owned(),
        id: env(&format!("{prefix}_CLIENT_ID"))?,
        secret: Zeroizing::new(env(&format!("{prefix}_CLIENT_SECRET"))?),
        authorize,
        exchange,
        redirect: format!("{origin}/api/v1/auth/sso/{name}/callback"),
    })
}
pub(super) fn availability() -> Value {
    json!({"google":config(GOOGLE).is_some(),"github":config(GITHUB).is_some()})
}

fn random() -> String {
    let mut bytes = [0; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL64.encode(bytes)
}
fn challenge(verifier: &str) -> String {
    URL64.encode(Sha256::digest(verifier.as_bytes()))
}
fn cookie(st: &AppState, name: &'static str, raw: String, secs: i64) -> Cookie<'static> {
    Cookie::build((name, raw))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(
            st.config.secure_cookie
                || env("OPSLINK_PUBLIC_URL").is_some_and(|v| v.starts_with("https://")),
        )
        .path("/api/v1/auth")
        .max_age(time::Duration::seconds(secs))
        .build()
}
fn clear(st: &AppState, jar: CookieJar, name: &'static str) -> CookieJar {
    jar.add(cookie(st, name, String::new(), 0))
}
fn flow_id(name: &str, state: &str, verifier: &str) -> String {
    hash_session_token(&format!("flow:{name}:{state}:{verifier}"))
}
fn nonce(state: &str, verifier: &str) -> String {
    hash_session_token(&format!("nonce:{state}:{verifier}"))
}
fn pending_id(raw: &str) -> String {
    hash_session_token(&format!("mfa:{raw}"))
}
fn subject(name: &str, id: &str) -> String {
    hash_session_token(&format!("identity:{name}:{id}"))
}
fn authorization(provider: &Provider, state: &str, verifier: &str) -> AppResult<String> {
    // Explicit, fixed scope prevents a previously approved OAuth grant from
    // selecting broader repository permissions when a scope is omitted.
    let scope = match provider.name.as_str() {
        GOOGLE => "openid",
        GITHUB => "read:user",
        _ => return Err(denied()),
    };
    let mut url = Url::parse(provider.authorize).map_err(|_| denied())?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &provider.id)
        .append_pair("redirect_uri", &provider.redirect)
        .append_pair("scope", scope)
        .append_pair("prompt", "select_account")
        .append_pair("state", state)
        .append_pair("code_challenge", &challenge(verifier))
        .append_pair("code_challenge_method", "S256");
    if provider.name == GOOGLE {
        url.query_pairs_mut()
            .append_pair("nonce", &nonce(state, verifier));
    }
    Ok(url.into())
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Start {
    bind: bool,
    remember: bool,
    password: String,
    otp: String,
    challenge: String,
}
pub(super) async fn start(
    State(st): State<AppState>,
    Path(name): Path<String>,
    jar: CookieJar,
    Json(req): Json<Start>,
) -> AppResult<(CookieJar, Json<Value>)> {
    let provider = config(&name)
        .ok_or_else(|| AppError::BadRequest("SSO provider is not configured".into()))?;
    let mut jar = jar;
    let mut existing = match jar.get(SESSION_COOKIE_NAME) {
        Some(c) => validate_session_token(&st.db, c.value()).await?,
        None => None,
    };
    if req.bind {
        let token = existing.clone().ok_or_else(denied)?;
        let auth = AuthSession {
            identity: lookup(&st, token.clone()).await?,
            token_hash: token,
        };
        factors::recheck(&st, &auth, req.password, &req.otp).await?;
    } else {
        if !managed(&st).await? {
            return Err(denied());
        }
        let _permit = gate(&Credentials {
            challenge: req.challenge,
            ..Default::default()
        })
        .await?;
        // Starting an unlock is independent of linking an identity. Revoke
        // the stale monitor-only session, then use a fresh sign-in and MFA.
        if let Some(token) = existing.take() {
            let who = lookup(&st, token.clone()).await?;
            if who.role != "admin" || who.unlocked(&st).await {
                return Err(denied());
            }
            st.db.delete_session(token).await?;
            jar = jar.add(build_clear_cookie(
                st.config.secure_cookie
                    || env("OPSLINK_PUBLIC_URL").is_some_and(|s| s.starts_with("https://")),
            ));
        }
    }
    let state = random();
    let verifier = random();
    let url = authorization(&provider, &state, &verifier)?;
    // A new explicit attempt replaces this browser's pending sign-in.
    let jar = discard(&st, password::discard(&st, jar).await?).await?;
    let digest = flow_id(&name, &state, &verifier);
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        tx.execute("DELETE FROM sso_flows WHERE expires<=unixepoch()",[])?;
        tx.execute("INSERT INTO sso_flows(digest,provider,session,remember,expires) VALUES(?,?,?,?,unixepoch()+300)",params![digest,name,existing,req.remember])?;
        tx.commit()?; Ok(())
    }).await?;
    Ok((
        jar.add(cookie(&st, FLOW, verifier, 300)),
        Json(json!({"url":url})),
    ))
}

fn decode(value: &str) -> AppResult<Vec<u8>> {
    URL64.decode(value).map_err(|_| denied())
}
#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    nonce: String,
    exp: i64,
    iat: i64,
    azp: Option<String>,
    nbf: Option<i64>,
}
fn claims_subject(c: Claims, id: &str, expected: &str, now: i64) -> AppResult<String> {
    if !matches!(
        c.iss.as_str(),
        "accounts.google.com" | "https://accounts.google.com"
    ) || c.aud != id
        || c.azp.as_deref().is_some_and(|v| v != id)
        || c.exp <= now
        || c.iat > now + 60
        || c.nbf.is_some_and(|n| n > now)
        || c.nonce != expected
        || c.sub.is_empty()
        || c.sub.len() > 255
    {
        return Err(denied());
    }
    Ok(subject(GOOGLE, &c.sub))
}
fn google_subject(token: &str, jwks: &Value, id: &str, expected: &str) -> AppResult<String> {
    let (signed, sig) = token.rsplit_once('.').ok_or_else(denied)?;
    let (head, payload) = signed.split_once('.').ok_or_else(denied)?;
    let header: Value = serde_json::from_slice(&decode(head)?).map_err(|_| denied())?;
    let kid = header["kid"].as_str().ok_or_else(denied)?;
    if header["alg"] != "RS256" || header.get("crit").is_some() {
        return Err(denied());
    }
    let key = jwks["keys"]
        .as_array()
        .and_then(|keys| {
            keys.iter().find(|k| {
                k["kid"] == kid && k["kty"] == "RSA" && k["alg"] == "RS256" && k["use"] == "sig"
            })
        })
        .ok_or_else(denied)?;
    let n = decode(key["n"].as_str().ok_or_else(denied)?)?;
    let e = decode(key["e"].as_str().ok_or_else(denied)?)?;
    RsaPublicKeyComponents { n, e }
        .verify(
            &RSA_PKCS1_2048_8192_SHA256,
            signed.as_bytes(),
            &decode(sig)?,
        )
        .map_err(|_| denied())?;
    let c = serde_json::from_slice(&decode(payload)?).map_err(|_| denied())?;
    claims_subject(c, id, expected, Utc::now().timestamp())
}
fn github_subject(user: &Value) -> AppResult<String> {
    let id = user["id"].as_u64().filter(|n| *n > 0).ok_or_else(denied)?;
    Ok(subject(GITHUB, &id.to_string()))
}
async fn json_response(req: reqwest::RequestBuilder) -> AppResult<Value> {
    let res = req.send().await.map_err(|_| denied())?;
    if !res.status().is_success() {
        return Err(denied());
    }
    res.json().await.map_err(|_| denied())
}
async fn exchange_code(
    provider: &Provider,
    code: &str,
    verifier: &str,
) -> AppResult<(reqwest::Client, Value)> {
    let http = crate::security::proxy::apply_to_builder(
        reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("OpsLink SSO")
            .timeout(std::time::Duration::from_secs(12)),
        crate::security::proxy::ProxyScope::SsoAuth,
    )
    .map_err(|_| denied())?
    .build()
    .map_err(|_| denied())?;
    let credentials = json_response(
        http.post(provider.exchange)
            .header("Accept", "application/json")
            .form(&[
                ("grant_type", "authorization_code"),
                ("client_id", provider.id.as_str()),
                ("client_secret", provider.secret.as_str()),
                ("code", code),
                ("redirect_uri", &provider.redirect),
                ("code_verifier", verifier),
            ]),
    )
    .await?;
    Ok((http, credentials))
}

// GitHub may reuse older scopes if the scope field is omitted. Always request
// a specific scope and require it to match before using the returned grant.
fn github_token(mut credentials: Value) -> AppResult<Zeroizing<String>> {
    if credentials["scope"] != "read:user" || credentials.get("error").is_some() {
        return Err(denied());
    }
    let Value::String(token) = credentials["access_token"].take() else {
        return Err(denied());
    };
    if token.is_empty() {
        return Err(denied());
    }
    Ok(Zeroizing::new(token))
}
async fn github_user(http: &reqwest::Client, token: &str) -> AppResult<Value> {
    json_response(
        http.get("https://api.github.com/user")
            .header("Accept", "application/vnd.github+json")
            .bearer_auth(token),
    )
    .await
}

async fn exchange(
    provider: &Provider,
    code: &str,
    state: &str,
    verifier: &str,
) -> AppResult<String> {
    let (http, credentials) = exchange_code(provider, code, verifier).await?;
    if provider.name == GOOGLE {
        let jwt = credentials["id_token"].as_str().ok_or_else(denied)?;
        let keys = json_response(http.get("https://www.googleapis.com/oauth2/v3/certs")).await?;
        google_subject(jwt, &keys, &provider.id, &nonce(state, verifier))
    } else {
        let token = github_token(credentials)?;
        github_subject(&github_user(&http, &token).await?)
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct Callback {
    state: String,
    code: String,
    error: String,
}
struct Flow {
    session: Option<String>,
    remember: bool,
}

async fn consume_flow(st: &AppState, name: &str, state: &str, verifier: &str) -> AppResult<Flow> {
    if state.len() != 43 || verifier.len() != 43 {
        return Err(denied());
    }
    let digest = flow_id(name, state, verifier);
    let provider = name.to_string();
    st.db.with_conn(move |c|{
        c.query_row("DELETE FROM sso_flows WHERE digest=? AND provider=? AND pending_user IS NULL AND expires>unixepoch() RETURNING session,remember",params![digest,provider],
            |r|Ok(Flow{session:r.get(0)?,remember:r.get(1)?})).optional()?.ok_or_else(denied)
    }).await
}
async fn link(st: &AppState, token: String, provider: String, subject: String) -> AppResult<()> {
    let who = lookup(st, token.clone()).await?;
    if who.role == "admin" && !who.unlocked(st).await {
        return Err(denied());
    }
    let wrapped = if who.role == "admin" {
        Some(wrap::sso::seal(st, &who.username, &provider, &subject).await?)
    } else {
        None
    };
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        let name=who.username;
        let n=tx.execute("INSERT OR IGNORE INTO sso_links(provider,subject,username,vault_wrap)
            SELECT ?,?,username,? FROM identities JOIN users USING(username) JOIN sessions ON token=token_hash
            WHERE token=? AND username=? AND grant_epoch IS ? AND role=? AND disabled=0 AND unixepoch(expires_at)>unixepoch()",
            params![provider,subject,wrapped,token,name,who.grant,who.role])?;
        if n!=1{return Err(AppError::Conflict("This account or provider is already linked".into()))}
        tx.execute("DELETE FROM sessions WHERE token_hash IN (SELECT token FROM identities WHERE username=? AND token<>?)",params![name,token])?;
        tx.execute("INSERT INTO jobs(kind,target,actor,status,finished) VALUES(?1,?2,?2,'success',unixepoch())",params![format!("user.{provider}.bind"),name])?;
        tx.commit()?; Ok(())
    }).await
}

struct Login {
    username: String,
    provider: String,
    subject: String,
    remember: bool,
}

// The provider and local second factor must both pass. The current vault
// epoch by itself is not an authentication factor for a different browser.
async fn complete(st: &AppState, login: Login, otp: Option<&str>) -> AppResult<Cookie<'static>> {
    let Login {
        username,
        provider,
        subject,
        remember,
    } = login;
    let name = username.clone();
    let p = provider.clone();
    let s = subject.clone();
    let (admin,encrypted,wrapped,last_step)=st.db.with_conn(move|c|{
        c.query_row("SELECT role='admin',otp,l.vault_wrap,last_step FROM users JOIN sso_links l USING(username)
             WHERE username=? AND disabled=0 AND l.provider=? AND l.subject=?",
             params![name,p,s],|r|Ok((r.get::<_,bool>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,i64>(3)?)))
             .optional()?.ok_or_else(denied)
    }).await?;
    let step = match (&encrypted, otp) {
        (Some(enc), Some(code)) => {
            let secret = st
                .service_key()
                .await?
                .decrypt(format!("otp:{username}").as_bytes(), enc)
                .await?;
            let current = crate::security::identity::verify(&secret, code)?;
            if current <= last_step {
                return Err(denied());
            }
            Some(current)
        }
        (None, None) if env("OPSLINK_REQUIRE_TOTP").as_deref() != Some("true") => None,
        _ => return Err(denied()),
    };
    let key = if admin {
        let sealed = wrapped.as_deref().ok_or(AppError::VaultNotInitialized)?;
        Some(
            wrap::sso::unseal(st, &username, &provider, &subject, sealed)
                .await
                .map_err(|_| AppError::VaultLocked)?,
        )
    } else {
        None
    };
    let (raw, ttl) = new_login(st, remember).await?;
    let hash = hash_session_token(&raw);
    let grant = move |epoch: Option<String>| {
        st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        if tx.execute("UPDATE users SET last_step=coalesce(?1,last_step)
            WHERE username=?2 AND disabled=0 AND otp IS ?3 AND (?1 IS NULL OR last_step<?1) AND (role='admin')=?4
            AND EXISTS(SELECT 1 FROM sso_links WHERE username=?2 AND provider=?5 AND subject=?6 AND vault_wrap IS ?7)",
            params![step,username,encrypted,admin,provider,subject,wrapped])?!=1 {return Err(denied())}
        tx.execute("INSERT INTO identities(token,username,grant_epoch) VALUES(?,?,?)",params![hash,username,epoch])?;
        tx.execute("INSERT INTO jobs(kind,target,actor,status,finished) VALUES(?1,?2,?2,'success',unixepoch())",params![format!("user.{provider}.login"),username])?;
        tx.commit()?;Ok(())
    })
    };
    let result = if let Some(key) = key {
        st.vault
            .activate_after(&st.db, key, |epoch| grant(Some(epoch)))
            .await
    } else {
        grant(None).await
    };
    if let Err(err) = result {
        st.db.delete_session(hash_session_token(&raw)).await?;
        return Err(err);
    }
    wake_login(st, &raw).await?;
    Ok(login_cookie(raw, ttl, st.config.secure_cookie))
}
async fn prepare(
    st: &AppState,
    provider: String,
    subject: String,
    remember: bool,
) -> AppResult<(Cookie<'static>, &'static str)> {
    let p = provider.clone();
    let s = subject.clone();
    let account=st.db.with_conn(move|c|{
        c.query_row("SELECT username,otp IS NOT NULL,role='admin' AND sso_links.vault_wrap IS NULL FROM sso_links JOIN users USING(username) WHERE provider=? AND subject=? AND disabled=0",
            params![p,s], |r|Ok((r.get::<_,String>(0)?,r.get::<_,bool>(1)?,r.get::<_,bool>(2)?))).optional().map_err(Into::into)
    }).await?;
    // This can only be reached after verifying the provider's own identity.
    // Do not distinguish disabled accounts from missing links.
    let (username, mfa, needs_migration) =
        account.ok_or_else(|| AppError::NotFound("Unavailable sign-in identity".into()))?;
    if needs_migration {
        // Existing v16 links cannot unlock a cold vault until the owner
        // authorizes the first envelope through a successful password login.
        return Err(AppError::VaultNotInitialized);
    }
    if mfa {
        let raw = random();
        let digest = pending_id(&raw);
        st.db.with_conn(move |c| {
            c.execute("INSERT INTO sso_flows(digest,provider,pending_user,pending_subject,remember,expires)
                VALUES(?,?,?,?,?,unixepoch()+180)",params![digest,provider,username,subject,remember])?;
            Ok(())
        }).await?;
        return Ok((cookie(st, MFA, raw, 180), "/"));
    }
    let cookie = complete(
        st,
        Login {
            provider,
            subject,
            username,
            remember,
        },
        None,
    )
    .await?;
    Ok((cookie, "/"))
}

async fn finish(
    st: &AppState,
    jar: &CookieJar,
    name: String,
    query: Callback,
) -> AppResult<(Option<Cookie<'static>>, &'static str)> {
    let provider = config(&name).ok_or_else(denied)?;
    let browser = jar.get(FLOW).ok_or_else(denied)?.value();
    let flow = consume_flow(st, &name, &query.state, browser).await?;
    if query.error == "access_denied" {
        return Ok((None, "/?sso=cancelled"));
    }
    if !query.error.is_empty() || query.code.is_empty() || query.code.len() > 4096 {
        return Err(denied());
    }
    let actual = match jar.get(SESSION_COOKIE_NAME) {
        Some(c) => validate_session_token(&st.db, c.value()).await?,
        None => None,
    };
    if flow.session != actual {
        return Err(denied());
    }
    let identity = exchange(&provider, &query.code, &query.state, browser).await?;
    if let Some(session) = flow.session {
        link(st, session, name, identity).await?;
        return Ok((None, "/?sso=linked"));
    }
    let (cookie, next) = prepare(st, name, identity, flow.remember).await?;
    Ok((Some(cookie), next))
}

pub(super) async fn callback(
    State(st): State<AppState>,
    Path(name): Path<String>,
    Query(query): Query<Callback>,
    jar: CookieJar,
) -> Response {
    let provider = match name.as_str() {
        GOOGLE => Some("google"),
        GITHUB => Some("github"),
        _ => None,
    };
    let result = finish(&st, &jar, name, query).await;
    let mut jar = clear(&st, jar, FLOW);
    let next = match result {
        Ok((Some(c), next)) => {
            jar = jar.add(c);
            next
        }
        Ok((None, next)) => next,
        Err(AppError::Conflict(_)) => "/?sso=conflict",
        Err(AppError::VaultNotInitialized) => "/?sso=upgrade",
        Err(AppError::VaultLocked) => "/?sso=key",
        Err(AppError::NotFound(_)) => "/?sso=unlinked",
        Err(_) => "/?sso=failed",
    };
    // Never echo callback errors, user identifiers, code or state into the URL.
    let next = match (next, provider) {
        ("/?sso=unlinked" | "/?sso=cancelled", Some(id)) => format!("{next}&provider={id}"),
        _ => next.to_owned(),
    };
    (
        jar,
        [("Referrer-Policy", "no-referrer")],
        Redirect::to(&next),
    )
        .into_response()
}
pub(super) async fn has_pending(st: &AppState, jar: &CookieJar) -> AppResult<bool> {
    let Some(cookie) = jar.get(MFA) else {
        return Ok(false);
    };
    let id = pending_id(cookie.value());
    st.db.with_conn(move|c|Ok(c.query_row(
        "SELECT EXISTS(SELECT 1 FROM sso_flows WHERE digest=? AND pending_user IS NOT NULL AND expires>unixepoch())",[id],|r|r.get(0)
    )?)).await
}
pub(super) async fn verify(
    State(st): State<AppState>,
    jar: CookieJar,
    Json(credentials): Json<Credentials>,
) -> AppResult<(CookieJar, Json<Value>)> {
    let _permit = rate_limit().await?;
    let id = pending_id(jar.get(MFA).ok_or_else(denied)?.value());
    let login=st.db.with_conn(move|c|{
        c.query_row("DELETE FROM sso_flows WHERE digest=? AND pending_user IS NOT NULL AND expires>unixepoch()
            RETURNING pending_user,provider,pending_subject,remember",[id],|r|Ok(Login{
            username:r.get(0)?,provider:r.get(1)?,subject:r.get(2)?,remember:r.get(3)?
        })).optional()?.ok_or_else(denied)
    }).await?;
    if config(&login.provider).is_none() {
        return Err(denied());
    }
    if let Some(c) = jar.get(SESSION_COOKIE_NAME)
        && validate_session_token(&st.db, c.value()).await?.is_some()
    {
        return Err(denied());
    }
    let new = complete(&st, login, Some(&credentials.otp)).await?;
    let jar = clear(&st, jar, MFA).add(new);
    let status = current(&st, &jar).await?;
    Ok((jar, status))
}
pub(super) async fn cancel(
    State(st): State<AppState>,
    jar: CookieJar,
    Json(_): Json<Value>,
) -> AppResult<(CookieJar, StatusCode)> {
    Ok((discard(&st, jar).await?, StatusCode::NO_CONTENT))
}
pub(super) async fn discard(st: &AppState, mut jar: CookieJar) -> AppResult<CookieJar> {
    if jar.get(FLOW).is_some() {
        jar = clear(st, jar, FLOW);
    }
    if let Some(c) = jar.get(MFA) {
        let id = pending_id(c.value());
        st.db
            .with_conn(move |c| {
                c.execute("DELETE FROM sso_flows WHERE digest=?", [id])?;
                Ok(())
            })
            .await?;
        jar = clear(st, jar, MFA);
    }
    Ok(jar)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::Config, db::Database};
    fn fixture() -> AppResult<(AppState, tempfile::TempDir)> {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::from_env();
        config.data_dir = dir.path().to_owned();
        Ok((AppState::new(config, Database::open_in_memory()?), dir))
    }

    #[test]
    fn origins_pkce_and_subjects_are_provider_bound() {
        assert_eq!(
            public_origin("https://ops.example/").as_deref(),
            Some("https://ops.example")
        );
        assert_eq!(
            public_origin("http://127.0.0.1:8932").as_deref(),
            Some("http://127.0.0.1:8932")
        );
        for invalid in [
            "http://ops.example",
            "https://secret@ops.example",
            "https://ops.example/another",
            "https://ops.example/#redirect",
        ] {
            assert!(public_origin(invalid).is_none());
        }
        // RFC 7636 Appendix B.
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(
            github_subject(&json!({"id":7,"login":"old"})).unwrap(),
            github_subject(&json!({"id":7,"login":"renamed"})).unwrap()
        );
        assert!(github_subject(&json!({"email":"someone@example.org"})).is_err());
        assert_ne!(subject(GOOGLE, "7"), subject(GITHUB, "7"));
    }

    // Generated offline with a throwaway test key. No private key or
    // external credential is required to exercise the RS256 validation path.
    #[test]
    fn google_signatures_verify_only_with_matching_audience_and_nonce() {
        let jwks = json!({"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":"fixture",
            "n":"zcXe05T1fkAz3rUBFdptj_3Tu6QpAUJpcG9jzF81DBs2enePeIFq8dGRg4H_HfyOgH417zgn3g1b3Vk7vdNBoun-jA5PNpj2iJ0THjjUPX1k2ydavUZ7JW6ZdxBo4CWgz3NjyDgxc-cyKE_TFGCN0lTb_UzD6XM277-dVgIFJ1OHhP5Q7FxKRahxb3NerdzIPvPMoJz_ZbcS-GKUBjwINWhUGTlYVT0OC2nmOf67BHy_auTY3sz-0YFnIO9wdqaao0UxXWdw3ngXbjGtEXFvGaRteNSMM8Zj8J-ua1j-_St-gbs_l_dJyKHObg6BslD_Trmv4HjMjPj6l7WYMbLxOw","e":"AQAB"}]});
        let token = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZpeHR1cmUifQ.eyJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLCJzdWIiOiJleGFtcGxlIiwiYXVkIjoiY2xpZW50Iiwibm9uY2UiOiJicm93c2VyIiwiaWF0IjoxNjAwMDAwMDAwLCJleHAiOjQxMDI0NDQ4MDB9.tfCeMimnxcBf0jNExT4G87vCEUh31XcfI1_ct3zgBJfzp84W4G4epqOfaP5UIQzN8KEbcZ87O2oqqaTTGc3xJZRT8DoffO-ch12cWQ3uEpNIXH9V7D4ivu2K_wP2SiqT4mURdOf7mODg7tO2ciMe3mgf9Nb-EYjPSrB8CNQRB9X59OFFweMuulbVFvKEymJ1T6guSS78gn1XT266faBwQQ0CD5CefLujgtLBlZ5I5oUqPWhYxrU-kGpJN_uwEduHOlAfj-NHyFbXay79kZa7qsaH55-jVFkc-bspqF-ynP3CWGlnlSzEAAlUi9OKvfC1Kf0pdsf7ovJuJEEw4uTvAQ";
        assert_eq!(
            google_subject(token, &jwks, "client", "browser").unwrap(),
            subject(GOOGLE, "example")
        );
        assert!(google_subject(token, &jwks, "other", "browser").is_err());
        assert!(google_subject(token, &jwks, "client", "another-browser").is_err());
        assert!(google_subject(&format!("{token}0"), &jwks, "client", "browser").is_err());
    }

    #[test]
    fn oidc_requires_correct_issuer_audience_nonce_and_time() {
        let claims = json!({"iss":"https://accounts.google.com","aud":"client","sub":"stable-id","nonce":"state","iat":90,"exp":200});
        assert_eq!(
            claims_subject(
                serde_json::from_value(claims.clone()).unwrap(),
                "client",
                "state",
                100
            )
            .unwrap(),
            subject(GOOGLE, "stable-id")
        );
        for (key, bad) in [
            ("iss", json!("https://invalid.example")),
            ("aud", json!("other")),
            ("azp", json!("other")),
            ("sub", json!("")),
            ("exp", json!(100)),
            ("nbf", json!(120)),
            ("iat", json!(170)),
            ("nonce", json!("wrong")),
        ] {
            let mut wrong = claims.clone();
            wrong[key] = bad;
            assert!(
                claims_subject(
                    serde_json::from_value(wrong).unwrap(),
                    "client",
                    "state",
                    100
                )
                .is_err()
            );
        }
        let unsigned = format!(
            "{}.{}.",
            URL64.encode(r#"{"alg":"none","kid":"test"}"#),
            URL64.encode(claims.to_string())
        );
        assert!(google_subject(&unsigned, &json!({"keys":[]}), "client", "state").is_err());
    }

    #[tokio::test]
    async fn state_is_one_use_browser_bound_and_expires() -> AppResult<()> {
        let (st, _dir) = fixture()?;
        let state = random();
        let browser = random();
        let digest = flow_id(GOOGLE, &state, &browser);
        let expired = random();
        let old = flow_id(GOOGLE, &expired, &browser);
        st.db.with_conn(move |c|{
            c.execute("INSERT INTO sso_flows(digest,provider,remember,expires) VALUES(?1,'google',1,unixepoch()+300),(?2,'google',1,unixepoch()-1)",params![digest,old])?;
            Ok(())
        }).await?;
        assert!(consume_flow(&st, GOOGLE, &expired, &browser).await.is_err());
        assert!(consume_flow(&st, GOOGLE, &state, &random()).await.is_err());
        assert!(consume_flow(&st, GITHUB, &state, &browser).await.is_err());
        assert!(consume_flow(&st, GOOGLE, &state, &browser).await?.remember);
        assert!(consume_flow(&st, GOOGLE, &state, &browser).await.is_err());
        Ok(())
    }

    #[test]
    fn github_grant_cannot_expand_signin_scope() {
        let grant = json!({"access_token":"test-value","scope":"repo"});
        assert!(github_token(grant).is_err());
        assert!(github_token(json!({"access_token":"test","scope":"read:user"})).is_ok());
        assert!(github_token(json!({"access_token":"test","scope":"repo,read:user"})).is_err());
        assert!(github_token(json!({"access_token":"test"})).is_err());
    }

    #[test]
    fn sign_in_and_binding_force_identity_only_account_selection() {
        for (provider, scope) in [(GOOGLE, "openid"), (GITHUB, "read:user")] {
            let auth = Provider {
                name: provider.to_owned(),
                id: "test-app".into(),
                secret: Zeroizing::new("not-exposed".into()),
                authorize: "https://example.org/authorize",
                exchange: "https://example.org/token",
                redirect: "https://ops.example.org/callback".into(),
            };
            let location = authorization(&auth, &random(), &random()).unwrap();
            let parsed = Url::parse(&location).unwrap();
            let query = parsed
                .query_pairs()
                .collect::<std::collections::HashMap<_, _>>();
            assert_eq!(query["prompt"], "select_account");
            assert_eq!(query["scope"], scope);
            assert!(!query.contains_key("login"));
            assert!(!location.contains("not-exposed"));
        }
    }

    #[tokio::test]
    async fn sso_requires_link_grants_fresh_epoch_and_never_bypasses_mfa() -> AppResult<()> {
        let (st, _dir) = fixture()?;
        let (jar, _) = super::super::setup(
            State(st.clone()),
            CookieJar::new(),
            Json(Credentials {
                username: "owner123".into(),
                password: "example-fixture-password".into(),
                ..Default::default()
            }),
        )
        .await?;
        let token = hash_session_token(jar.get(SESSION_COOKIE_NAME).unwrap().value());
        let id = subject(GITHUB, "123");
        assert!(
            prepare(&st, GITHUB.to_string(), id.clone(), true)
                .await
                .is_err()
        );
        link(&st, token.clone(), GITHUB.to_string(), id.clone()).await?;
        st.db
            .with_conn(|c| {
                assert_eq!(
                    c.query_row("SELECT count(*) FROM project_keys", [], |r| r
                        .get::<_, i64>(0))?,
                    0
                );
                assert_eq!(
                    c.query_row("SELECT count(*) FROM sso_links", [], |r| r.get::<_, i64>(0))?,
                    1
                );
                Ok(())
            })
            .await?;
        assert!(
            link(
                &st,
                token.clone(),
                GITHUB.to_string(),
                subject(GITHUB, "456")
            )
            .await
            .is_err()
        );
        let (login, _) = prepare(&st, GITHUB.to_string(), id.clone(), true).await?;
        let user = lookup(&st, hash_session_token(login.value())).await?;
        assert!(user.unlocked(&st).await);
        st.vault.lock().await;
        assert!(!user.unlocked(&st).await);
        assert!(
            link(&st, token, GOOGLE.to_string(), subject(GOOGLE, "456"))
                .await
                .is_err()
        );
        let (locked, path) = prepare(&st, GITHUB.to_string(), id.clone(), false).await?;
        assert_eq!(path, "/");
        assert!(
            lookup(&st, hash_session_token(locked.value()))
                .await?
                .unlocked(&st)
                .await
        );
        assert!(!user.unlocked(&st).await);
        assert!(locked.max_age().is_none());
        st.vault.lock().await;
        let secret = [0x17u8; 20];
        let encrypted = st
            .service_key()
            .await?
            .encrypt(
                b"otp:owner123",
                &data_encoding::BASE32_NOPAD.encode(&secret),
            )
            .await?;
        st.db
            .with_conn(move |c| {
                c.execute("UPDATE users SET otp=?", [encrypted])?;
                Ok(())
            })
            .await?;
        let (challenge, _) = prepare(&st, GITHUB.to_string(), id.clone(), true).await?;
        assert_eq!(challenge.name(), MFA);
        let jar = CookieJar::new().add(challenge);
        assert!(has_pending(&st, &jar).await?);
        assert!(
            complete(
                &st,
                Login {
                    username: "owner123".into(),
                    provider: GITHUB.into(),
                    subject: id.clone(),
                    remember: true
                },
                None
            )
            .await
            .is_err()
        );
        let login = || Login {
            username: "owner123".into(),
            provider: GITHUB.into(),
            subject: id.clone(),
            remember: true,
        };
        assert!(complete(&st, login(), Some("bogus")).await.is_err());
        assert!(!st.vault.is_unlocked().await);
        let valid = crate::security::identity::totp(&secret, chrono::Utc::now().timestamp() / 30);
        let login_cookie = complete(&st, login(), Some(&valid)).await?;
        assert!(
            lookup(&st, hash_session_token(login_cookie.value()))
                .await?
                .unlocked(&st)
                .await
        );
        st.vault.lock().await;
        assert!(complete(&st, login(), Some(&valid)).await.is_err());
        assert!(!st.vault.is_unlocked().await);
        st.db
            .with_conn(|c| {
                c.execute("UPDATE users SET disabled=1", [])?;
                Ok(())
            })
            .await?;
        assert!(!has_pending(&st, &jar).await?);
        assert!(prepare(&st, GITHUB.to_string(), id, true).await.is_err());
        Ok(())
    }

    fn owner() -> Json<Credentials> {
        Json(Credentials {
            username: "owner123".into(),
            password: "a-temporary-test-password".into(),
            ..Default::default()
        })
    }
    #[tokio::test]
    async fn migrated_binding_survives_restart_and_cannot_cross_identities() -> AppResult<()> {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.path().to_path_buf();
        let open = || -> AppResult<AppState> {
            Ok(AppState::new(cfg.clone(), Database::open(&cfg.db_path())?))
        };
        let id = subject(GOOGLE, "test-id");
        let sample;
        {
            let st = open()?;
            let _ = super::super::setup(State(st.clone()), CookieJar::new(), owner()).await?;
            sample = st
                .vault
                .encrypt(b"sample", "encryption survives restart")
                .await?;
            let legacy = id.clone();
            st.db.with_conn(move|c|{
                c.execute("INSERT INTO sso_links(provider,subject,username) VALUES('google',?,'owner123')",[legacy])?;
                Ok(())
            }).await?;
            st.vault.lock().await;
            assert!(matches!(
                prepare(&st, GOOGLE.into(), id.clone(), true).await,
                Err(AppError::VaultNotInitialized)
            ));
            assert!(!dir.path().join("sso.key").exists());
            let _ = super::super::login(State(st.clone()), CookieJar::new(), owner()).await?;
            let meta = std::fs::metadata(dir.path().join("sso.key")).unwrap();
            assert_eq!(meta.len(), 32);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            }
        }
        let st = open()?;
        assert!(!st.vault.is_unlocked().await);
        let (after, _) = prepare(&st, GOOGLE.into(), id.clone(), true).await?;
        assert!(
            lookup(&st, hash_session_token(after.value()))
                .await?
                .unlocked(&st)
                .await
        );
        assert_eq!(
            st.vault.decrypt(b"sample", &sample).await?.as_str(),
            "encryption survives restart"
        );
        let copy = st
            .db
            .with_conn(|c| {
                Ok(c.query_row(
                    "SELECT vault_wrap FROM sso_links WHERE provider='google'",
                    [],
                    |r| r.get::<_, String>(0),
                )?)
            })
            .await?;
        assert!(
            wrap::sso::unseal(&st, "wrong", GOOGLE, &id, &copy)
                .await
                .is_err()
        );
        assert!(
            wrap::sso::unseal(&st, "owner123", GITHUB, &id, &copy)
                .await
                .is_err()
        );
        assert!(
            wrap::sso::unseal(&st, "owner123", GOOGLE, "wrong", &copy)
                .await
                .is_err()
        );
        st.vault.lock().await;
        std::fs::remove_file(dir.path().join("sso.key")).unwrap();
        assert!(matches!(
            prepare(&st, GOOGLE.into(), id.clone(), true).await,
            Err(AppError::VaultLocked)
        ));
        assert!(!dir.path().join("sso.key").exists());
        assert!(!st.vault.is_unlocked().await);
        let _ = super::super::login(State(st.clone()), CookieJar::new(), owner()).await?;
        assert!(st.vault.is_unlocked().await);
        Ok(())
    }

    #[tokio::test]
    async fn viewer_never_gets_a_vault_grant_and_unlink_revokes_admin() -> AppResult<()> {
        let (st, _dir) = fixture()?;
        let (jar, _) = super::super::setup(State(st.clone()), CookieJar::new(), owner()).await?;
        let token = hash_session_token(jar.get(SESSION_COOKIE_NAME).unwrap().value());
        let id = subject(GOOGLE, "owner");
        link(&st, token, GOOGLE.to_owned(), id.clone()).await?;
        st.vault.lock().await;
        let viewer = subject(GOOGLE, "viewer");
        let key = viewer.clone();
        st.db
            .with_conn(move |c| {
                c.execute("DELETE FROM sso_links", [])?;
                c.execute(
                    "INSERT INTO users(username,role,password) VALUES('reader','viewer','')",
                    [],
                )?;
                c.execute(
                    "INSERT INTO sso_links(provider,subject,username) VALUES('google',?,'reader')",
                    [key],
                )?;
                Ok(())
            })
            .await?;
        assert!(prepare(&st, GOOGLE.into(), id, false).await.is_err());
        let (cookie, _) = prepare(&st, GOOGLE.into(), viewer, false).await?;
        let who = lookup(&st, hash_session_token(cookie.value())).await?;
        assert_eq!(who.role, "viewer");
        assert!(who.grant.is_none());
        assert!(!st.vault.is_unlocked().await);
        Ok(())
    }

    #[tokio::test]
    async fn valid_owner_activity_provisions_existing_link_and_rename_rewraps() -> AppResult<()> {
        let (st, _dir) = fixture()?;
        let (jar, _) = super::super::setup(State(st.clone()), CookieJar::new(), owner()).await?;
        let token = hash_session_token(jar.get(SESSION_COOKIE_NAME).unwrap().value());
        let owner_session = AuthSession {
            token_hash: token.clone(),
            identity: lookup(&st, token.clone()).await?,
        };
        let id = subject(GOOGLE, "existing-owner");
        let sample = id.clone();
        st.db.with_conn(move|c|{
            c.execute("INSERT INTO sso_links(provider,subject,username) VALUES('google',?,'owner123')",[sample])?;
            Ok(())
        }).await?;
        let _ = super::super::activity(State(st.clone()), owner_session.clone(), jar).await?;
        let sealed = st
            .db
            .with_conn(|c| {
                Ok(c.query_row("SELECT vault_wrap FROM sso_links", [], |r| {
                    r.get::<_, String>(0)
                })?)
            })
            .await?;
        let req = serde_json::from_value(
            json!({"username":"renamed","current_password":owner().0.password}),
        )?;
        let _ = crate::security::identity::profile(
            State(st.clone()),
            UnlockedAuth {
                session: owner_session,
            },
            Json(req),
        )
        .await?;
        assert!(!st.vault.is_unlocked().await);
        assert!(lookup(&st, token).await.is_err());
        assert!(
            wrap::sso::unseal(&st, "renamed", GOOGLE, &id, &sealed)
                .await
                .is_err()
        );
        let (signed, _) = prepare(&st, GOOGLE.into(), id, false).await?;
        let user = lookup(&st, hash_session_token(signed.value())).await?;
        assert_eq!(user.username, "renamed");
        assert!(user.unlocked(&st).await);
        Ok(())
    }

    #[tokio::test]
    async fn failed_grant_transaction_does_not_unlock_the_vault() -> AppResult<()> {
        let (st, _dir) = fixture()?;
        let (jar, _) = super::super::setup(State(st.clone()), CookieJar::new(), owner()).await?;
        let id = subject(GITHUB, "existing-owner");
        let token = hash_session_token(jar.get(SESSION_COOKIE_NAME).unwrap().value());
        link(&st, token, GITHUB.into(), id.clone()).await?;
        st.vault.lock().await;
        st.db
            .with_conn(|c| {
                c.execute_batch(
                    "CREATE TEMP TRIGGER reject_grant BEFORE INSERT ON identities
              BEGIN SELECT RAISE(ABORT,'rejected grant'); END;",
                )?;
                Ok(())
            })
            .await?;
        assert!(prepare(&st, GITHUB.into(), id, false).await.is_err());
        assert!(!st.vault.is_unlocked().await);
        Ok(())
    }
}
