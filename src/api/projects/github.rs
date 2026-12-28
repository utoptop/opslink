//! Project GitHub Apps verify the current admin without linking any SSO identity.
//! Browser authorizations discover permitted installations. A one-time selection
//! stores a sealed installation reference, never a GitHub user access token.
use super::*;
use crate::api::client_api::github::{
    Subject, check_app_reference, permission_scopes, safe_permissions,
};
use crate::{
    api::catalog::{GitApp, app_generation, github_app, require_app_owner, select_app},
    security::{
        auth::{SESSION_COOKIE_NAME, hash_session_token, validate_session_token},
        identity::{denied, env, lookup},
    },
};
use axum::{
    extract::Query,
    response::{IntoResponse, Redirect, Response as HttpResponse},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
};
use rand::Rng;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, time::Instant};
use tokio::sync::Mutex;
use url::Url;

const COOKIE: &str = "opslink_app_install";
const TTL: u64 = 300;
const CALLBACK: &str = "/api/v1/projects/github/callback";
const PAGE: u32 = 50;

#[derive(Clone, Serialize)]
struct Installation {
    id: u64,
    login: String,
    selection: String,
    #[serde(flatten)]
    subject: Subject,
    permissions: Value,
}

enum Step {
    Authorize { digest: String },
    Exchanging { digest: String },
    Select { installations: Vec<Installation> },
}
// Keep only a non-secret snapshot in the session. The digest also covers
// environment and legacy registrations, which have no database generation.
#[derive(Clone, PartialEq, Eq)]
struct Registration {
    id: String,
    generation: i64,
    digest: [u8; 32],
}
impl Registration {
    fn new(app: &GitApp, generation: i64) -> Self {
        let mut hash = Sha256::new();
        for field in [
            &app.app_id,
            &app.slug,
            &app.client_id,
            &app.client_secret,
            &app.private_key,
        ] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field.as_bytes());
        }
        Self {
            id: app.app_id.clone(),
            generation,
            digest: hash.finalize().into(),
        }
    }
    fn cache_key(&self, account: &str, version: i64, installation: u64) -> String {
        format!(
            "git-installation:{account}:{version}:{}:{installation}:{}:{}",
            self.id,
            self.generation,
            B64.encode(self.digest)
        )
    }
}
struct Flow {
    deadline: Instant,
    epoch: String,
    registration: Registration,
    step: Step,
}
struct Cached {
    deadline: Instant,
    cipher: String,
}

#[derive(Default)]
pub(crate) struct GithubState {
    // One pending connection per unlocked browser session. No bearer tokens here.
    flows: Mutex<HashMap<String, Flow>>,
    tokens: Mutex<HashMap<String, Cached>>,
}
impl GithubState {
    async fn put(
        &self,
        session: &str,
        epoch: &str,
        registration: &Registration,
        step: Step,
    ) -> AppResult<()> {
        let mut flows = self.flows.lock().await;
        let now = Instant::now();
        flows.retain(|_, f| f.deadline > now);
        if flows.len() >= 128 && !flows.contains_key(session) {
            return Err(bad("待授权连接过多，请稍后再试"));
        }
        flows.insert(
            session.to_string(),
            Flow {
                deadline: now + Duration::from_secs(TTL),
                epoch: epoch.into(),
                registration: registration.clone(),
                step,
            },
        );
        Ok(())
    }
    // An older tab can return after the user has switched account. Match
    // the request before consuming it and check it again after the network call.
    async fn exchange(&self, session: &str, epoch: &str, digest: &str) -> AppResult<Registration> {
        let mut flows = self.flows.lock().await;
        let flow = flows
            .get_mut(session)
            .filter(|f| {
                f.active(epoch)
                    && matches!(&f.step,Step::Authorize{digest:expected} if expected==digest)
            })
            .ok_or_else(denied)?;
        flow.step = Step::Exchanging {
            digest: digest.to_owned(),
        };
        Ok(flow.registration.clone())
    }
    async fn complete(
        &self,
        session: &str,
        epoch: &str,
        registration: &Registration,
        digest: &str,
        installations: Vec<Installation>,
    ) -> AppResult<()> {
        let mut flows = self.flows.lock().await;
        let flow = flows
            .get_mut(session)
            .filter(|f| {
                f.active(epoch)
                    && &f.registration == registration
                    && matches!(&f.step, Step::Exchanging{digest:expected} if expected==digest)
            })
            .ok_or_else(denied)?;
        flow.step = Step::Select { installations };
        flow.deadline = Instant::now() + Duration::from_secs(TTL);
        Ok(())
    }
    async fn choose(
        &self,
        session: &str,
        epoch: &str,
        requested: Option<&str>,
        id: u64,
    ) -> AppResult<(Registration, Installation)> {
        let mut flows = self.flows.lock().await;
        let flow = flows
            .get(session)
            .filter(|f| f.active(epoch) && requested.is_none_or(|v| v == f.registration.id))
            .ok_or_else(denied)?;
        let selection = match &flow.step {
            Step::Select { installations } => installations.iter().find(|i| i.id == id),
            _ => None,
        }
        .cloned()
        .ok_or_else(|| bad("未找到该安装或授权已过期，请重新连接 GitHub App"))?;
        let registration = flow.registration.clone();
        flows.remove(session);
        Ok((registration, selection))
    }
}
impl Flow {
    fn active(&self, epoch: &str) -> bool {
        self.deadline > Instant::now() && self.epoch == epoch
    }
}

fn app_error() -> AppError {
    bad("请选择可用的独立 GitHub App。账号登录的 OAuth App 不授予项目权限")
}

fn valid_id(id: &str) -> bool {
    id.parse::<i64>()
        .is_ok_and(|n| n > 0 && n.to_string() == id)
}

async fn generation(st: &AppState, id: &str) -> AppResult<i64> {
    let id = id.to_owned();
    st.db.with_conn(move |c| app_generation(c, &id)).await
}

// Only interactive requests can select a default. Background callers always
// resolve an exact app from the encrypted installation reference.
async fn load_app(
    st: &AppState,
    user: Option<&str>,
    requested: Option<&str>,
) -> AppResult<(GitApp, Registration)> {
    let id = match requested {
        Some(v) => v.to_owned(),
        None => select_app(st, user.ok_or_else(denied)?, None)
            .await?
            .ok_or_else(app_error)?
            .app_id
            .clone(),
    };
    if !valid_id(&id) {
        return Err(app_error());
    }
    let before = generation(st, &id).await?;
    let app = if let Some(user) = user {
        select_app(st, user, Some(&id))
            .await?
            .ok_or_else(app_error)?
    } else {
        github_app(st, &id).await?
    };
    if app.app_id != id
        || !component(&app.slug)
        || app.client_id.is_empty()
        || app.client_secret.is_empty()
        || app.private_key.is_empty()
        || env("OPSLINK_GITHUB_SSO_CLIENT_ID").as_deref() == Some(app.client_id.as_str())
    {
        return Err(app_error());
    }
    if generation(st, &id).await? != before {
        return Err(stale());
    }
    let registration = Registration::new(&app, before);
    Ok((app, registration))
}

async fn require_registration(
    st: &AppState,
    user: Option<&str>,
    registration: &Registration,
) -> AppResult<GitApp> {
    let (app, current) = load_app(st, user, Some(&registration.id)).await?;
    if &current != registration {
        return Err(stale());
    }
    Ok(app)
}

fn install_url(app: &GitApp) -> String {
    format!("https://github.com/apps/{}/installations/new", app.slug)
}
fn callback_url() -> AppResult<String> {
    let addr = env("OPSLINK_PUBLIC_URL").ok_or_else(app_error)?;
    let mut origin = Url::parse(&addr).map_err(|_| app_error())?;
    if !(origin.scheme() == "https"
        || (origin.scheme() == "http"
            && matches!(origin.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"))))
        || !origin.has_host()
        || !origin.username().is_empty()
        || origin.password().is_some()
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
    {
        return Err(app_error());
    }
    origin.set_path(CALLBACK);
    Ok(origin.into())
}
pub(crate) async fn overview(st: &AppState, auth: &UnlockedAuth) -> AppResult<Value> {
    let session = &auth.session;
    let epoch = session.identity.grant.as_deref().ok_or_else(denied)?;
    let pending = {
        let mut flows = st.github.flows.lock().await;
        flows.retain(|_, f| f.deadline > Instant::now());
        flows
            .get(&session.token_hash)
            .filter(|f| f.active(epoch))
            .map(|f| f.registration.clone())
    };
    let requested = pending.as_ref().map(|r| r.id.as_str());
    let Ok((app, current)) = load_app(st, Some(&session.identity.username), requested).await else {
        return Ok(
            json!({"enabled":false,"app_id":null,"slug":null,"install_url":null,"installations":[]}),
        );
    };
    let flows = st.github.flows.lock().await;
    let installs = flows
        .get(&session.token_hash)
        .filter(|f| {
            f.active(epoch) && f.registration == current && pending.as_ref() == Some(&current)
        })
        .and_then(|f| match &f.step {
            Step::Select { installations } => Some(installations.as_slice()),
            _ => None,
        })
        .unwrap_or_default();
    Ok(
        json!({"enabled":callback_url().is_ok(),"app_id":app.app_id,"slug":app.slug,
        "install_url":install_url(&app),"installations":installs}),
    )
}

fn nonce() -> String {
    let mut bytes = [0; 32];
    rand::rng().fill_bytes(&mut bytes);
    B64.encode(bytes)
}
fn flow_digest(state: &str, verifier: &str) -> String {
    hash_session_token(&format!("project-app:{state}:{verifier}"))
}
fn cookie_name(state: &str) -> String {
    // Deleting a stale verifier must never clear a newer tab's cookie.
    format!("{COOKIE}_{}", &hash_session_token(state)[..24])
}
fn flow_cookie(st: &AppState, state: &str, value: String, seconds: u64) -> Cookie<'static> {
    Cookie::build((cookie_name(state), value))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(
            st.config.secure_cookie
                || env("OPSLINK_PUBLIC_URL").is_some_and(|s| s.starts_with("https://")),
        )
        .path(CALLBACK)
        .max_age(time::Duration::seconds(seconds as i64))
        .build()
}
fn authorize(client_id: &str, redirect: &str, state: &str, verifier: &str) -> String {
    let mut url =
        Url::parse("https://github.com/login/oauth/authorize").expect("fixed GitHub endpoint");
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect)
        .append_pair("prompt", "select_account")
        .append_pair("state", state)
        .append_pair(
            "code_challenge",
            &B64.encode(Sha256::digest(verifier.as_bytes())),
        )
        .append_pair("code_challenge_method", "S256");
    url.into()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Connect {
    app_id: Option<String>,
}
pub(super) async fn connect(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    jar: CookieJar,
    body: axum::body::Bytes,
) -> AppResult<(CookieJar, Json<Value>)> {
    // The legacy request had no body. Reject malformed or ambiguous input
    // rather than selecting an unrelated registration after a decode error.
    let req: Connect = if body.is_empty() {
        Connect { app_id: None }
    } else {
        serde_json::from_slice(&body).map_err(|_| bad("无效的 GitHub App 选择"))?
    };
    let (app, registration) = load_app(
        &st,
        Some(&auth.session.identity.username),
        req.app_id.as_deref(),
    )
    .await?;
    let state = nonce();
    let verifier = nonce();
    let url = authorize(&app.client_id, &callback_url()?, &state, &verifier);
    st.github
        .put(
            &auth.session.token_hash,
            auth.session.identity.grant.as_deref().ok_or_else(denied)?,
            &registration,
            Step::Authorize {
                digest: flow_digest(&state, &verifier),
            },
        )
        .await?;
    Ok((
        jar.add(flow_cookie(&st, &state, verifier, TTL)),
        Json(
            json!({"url":url,"app_id":app.app_id,"slug":app.slug,"install_url":install_url(&app)}),
        ),
    ))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct Callback {
    code: String,
    state: String,
}

fn parse_installations(payload: &Value, app_id: u64) -> AppResult<Vec<Installation>> {
    let rows = payload["installations"].as_array().ok_or_else(denied)?;
    let mut list = Vec::new();
    for row in rows {
        // Never trust an installation_id supplied in a browser redirect.
        if row["app_id"].as_u64() != Some(app_id)
            || !row["suspended_at"].is_null()
            || !matches!(
                row["account"]["type"].as_str(),
                Some("User" | "Organization")
            )
        {
            continue;
        }
        let Ok(subject) = Subject::parse(&row["account"]) else {
            continue;
        };
        let Some(id) = row["id"]
            .as_u64()
            .filter(|id| *id > 0 && i64::try_from(*id).is_ok())
        else {
            continue;
        };
        let selection = if row["repository_selection"] == "all" {
            "all"
        } else {
            "selected"
        };
        list.push(Installation {
            id,
            login: subject.github_login.clone(),
            selection: selection.into(),
            subject,
            permissions: safe_permissions(&row["permissions"]),
        });
    }
    Ok(list)
}

async fn finish(st: &AppState, jar: &CookieJar, params: Callback) -> AppResult<()> {
    let verifier = jar
        .get(&cookie_name(&params.state))
        .ok_or_else(denied)?
        .value();
    let raw = jar.get(SESSION_COOKIE_NAME).ok_or_else(denied)?.value();
    let session = validate_session_token(&st.db, raw)
        .await?
        .ok_or_else(denied)?;
    let user = lookup(st, session.clone()).await?;
    if !user.unlocked(st).await {
        return Err(denied());
    }
    let epoch = user.grant.as_deref().ok_or_else(denied)?;
    let digest = flow_digest(&params.state, verifier);
    let registration = st.github.exchange(&session, epoch, &digest).await?;
    if params.code.is_empty() || params.code.len() > 4096 {
        return Err(denied());
    }
    let app = require_registration(st, Some(&user.username), &registration).await?;
    let reply = client()?
        .post("https://github.com/login/oauth/access_token")
        .header("Accept", "application/json")
        .form(&[
            ("client_id", app.client_id.as_str()),
            ("client_secret", app.client_secret.as_str()),
            ("code", params.code.as_str()),
            ("redirect_uri", callback_url()?.as_str()),
            ("code_verifier", verifier),
        ]);
    let mut reply = get_json(reply).await?;
    let token = take_token(&mut reply)?;
    // A user-scoped token proves which installations are available to the
    // selected GitHub user. Never store it or a refresh token.
    drop(reply);
    let app_id = app.app_id.parse::<u64>().map_err(|_| app_error())?;
    let viewer = get_json(
        client()?
            .get("https://api.github.com/user")
            .bearer_auth(token.as_str()),
    )
    .await?;
    let viewer = Subject::parse(&viewer)?;
    let mut installations = Vec::new();
    for page in 1..=10 {
        let (result, more) = page_json(
            client()?
                .get("https://api.github.com/user/installations")
                .bearer_auth(token.as_str()),
            page,
            100,
        )
        .await?;
        // A collaborator may see another user's repositories. Only the
        // signed-in owner can attach a personal installation.
        installations.extend(
            parse_installations(&result, app_id)?
                .into_iter()
                .filter(|i| {
                    i.subject.account_type == "Organization"
                        || (i.subject.account_type == "User"
                            && i.subject.github_id == viewer.github_id)
                }),
        );
        if !more {
            break;
        }
    }
    let current = lookup(st, session.clone()).await?;
    if !current.unlocked(st).await
        || current.username != user.username
        || current.grant != user.grant
    {
        return Err(denied());
    }
    require_registration(st, Some(&user.username), &registration).await?;
    st.github
        .complete(&session, epoch, &registration, &digest, installations)
        .await
}
pub(super) async fn callback(
    State(st): State<AppState>,
    jar: CookieJar,
    Query(params): Query<Callback>,
) -> HttpResponse {
    let clear = flow_cookie(&st, &params.state, String::new(), 0);
    let result = timeout(Duration::from_secs(35), finish(&st, &jar, params)).await;
    let next = if matches!(result, Ok(Ok(()))) {
        "/#github=select"
    } else {
        "/#github=failed"
    };
    (
        jar.add(clear),
        [
            ("Referrer-Policy", "no-referrer"),
            ("Cache-Control", "no-store"),
        ],
        Redirect::to(next),
    )
        .into_response()
}

fn take_token(payload: &mut Value) -> AppResult<Zeroizing<String>> {
    if !payload.is_object() {
        return Err(denied());
    }
    if let Value::String(refresh) = payload["refresh_token"].take() {
        drop(Zeroizing::new(refresh));
    }
    let Value::String(raw) = payload["access_token"].take() else {
        return Err(denied());
    };
    let token = Zeroizing::new(raw);
    if !(8..=8192).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(denied());
    }
    Ok(token)
}

fn key_error() -> AppError {
    bad("GitHub App 私钥不可用，请检查 PEM 文件及应用 ID")
}
pub(crate) fn sign_jwt(client_id: &str, pem: &str, now: i64) -> AppResult<Zeroizing<String>> {
    let pem = pem.trim();
    let pkcs8 = pem.starts_with("-----BEGIN PRIVATE KEY-----");
    let label = if pkcs8 {
        "PRIVATE KEY"
    } else {
        "RSA PRIVATE KEY"
    };
    let body = pem
        .strip_prefix(&format!("-----BEGIN {label}-----"))
        .and_then(|v| v.strip_suffix(&format!("-----END {label}-----")))
        .ok_or_else(key_error)?;
    let encoded = Zeroizing::new(body.split_ascii_whitespace().collect::<String>());
    let der = Zeroizing::new(
        STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| key_error())?,
    );
    let rsa = if pkcs8 {
        RsaKeyPair::from_pkcs8(&der)
    } else {
        RsaKeyPair::from_der(&der)
    }
    .map_err(|_| key_error())?;
    let header = B64.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let body = B64.encode(serde_json::to_vec(
        &json!({"iss":client_id,"iat":now-60,"exp":now+480}),
    )?);
    let data = format!("{header}.{body}");
    let mut signature = vec![0; rsa.public().modulus_len()];
    rsa.sign(
        &RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        data.as_bytes(),
        &mut signature,
    )
    .map_err(|_| key_error())?;
    Ok(Zeroizing::new(format!("{data}.{}", B64.encode(signature))))
}

async fn mint(app: &GitApp, installation: u64) -> AppResult<(Zeroizing<String>, Instant)> {
    let now = chrono::Utc::now().timestamp();
    let jwt = sign_jwt(&app.client_id, &app.private_key, now)?;
    let value = get_json(
        client()?
            .post(format!(
                "https://api.github.com/app/installations/{installation}/access_tokens"
            ))
            .bearer_auth(jwt.as_str())
            .json(&json!({"permissions":{"contents":"read"}})),
    )
    .await?;
    parse_installation_token(value, chrono::Utc::now().timestamp())
}

fn parse_installation_token(mut value: Value, now: i64) -> AppResult<(Zeroizing<String>, Instant)> {
    if value["permissions"]["contents"] != "read" {
        return Err(bad("GitHub App 缺少 Contents 只读权限，请检查安装授权"));
    }
    let expires = value["expires_at"]
        .as_str()
        .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
        .map(|v| v.timestamp())
        .ok_or_else(denied)?;
    let ttl = (expires - now - 120).clamp(0, 600);
    if ttl == 0 {
        return Err(bad("GitHub App 短期凭据已过期，请检查服务器时钟"));
    }
    value["access_token"] = value["token"].take();
    Ok((
        take_token(&mut value)?,
        Instant::now() + Duration::from_secs(ttl as u64),
    ))
}

async fn cache_token(st: &AppState, key: &str, token: &str, deadline: Instant) -> AppResult<()> {
    let cipher = st.vault.encrypt(key.as_bytes(), token).await?;
    let mut cache = st.github.tokens.lock().await;
    cache.retain(|_, item| item.deadline > Instant::now());
    if cache.len() >= 48
        && !cache.contains_key(key)
        && let Some(expiring) = cache
            .iter()
            .min_by_key(|(_, item)| item.deadline)
            .map(|(key, _)| key.clone())
    {
        cache.remove(&expiring);
    }
    cache.insert(key.into(), Cached { cipher, deadline });
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct Reference {
    app_id: String,
    installation: u64,
}

pub(crate) async fn forget_tokens(st: &AppState, id: &str) {
    if id.starts_with("app-") {
        let prefix = format!("git-installation:{id}:");
        st.github
            .tokens
            .lock()
            .await
            .retain(|key, _| !key.starts_with(&prefix));
    }
}
pub(super) async fn installation_token(
    st: &AppState,
    id: &str,
    version: i64,
    data: &str,
) -> AppResult<Zeroizing<String>> {
    let reference = serde_json::from_str::<Reference>(data).map_err(|_| app_error())?;
    let account = id.to_owned();
    let app_id = reference.app_id.clone();
    let installation = reference.installation;
    st.db
        .with_conn(move |c| check_app_reference(c, &account, &app_id, installation))
        .await?;
    let (app, registration) = load_app(st, None, Some(&reference.app_id)).await?;
    let key = registration.cache_key(id, version, installation);
    let cached = st
        .github
        .tokens
        .lock()
        .await
        .get(&key)
        .filter(|entry| entry.deadline > Instant::now())
        .map(|entry| entry.cipher.clone());
    if let Some(cipher) = cached {
        return st.vault.decrypt(key.as_bytes(), &cipher).await;
    }
    let (token, deadline) = mint(&app, installation).await?;
    // Do not repopulate the cache if the App changed during the exchange.
    require_registration(st, None, &registration).await?;
    cache_token(st, &key, &token, deadline).await?;
    Ok(token)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Select {
    app_id: Option<String>,
    installation_id: u64,
}

pub(super) async fn install(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<Select>,
) -> AppResult<Json<Value>> {
    let session = &auth.session;
    let epoch = session.identity.grant.as_deref().ok_or_else(denied)?;
    // Older clients omit app_id. Only the authorized session can supply it.
    let (registration, installation) = st
        .github
        .choose(
            &session.token_hash,
            epoch,
            req.app_id.as_deref(),
            req.installation_id,
        )
        .await?;
    let app = require_registration(&st, Some(&session.identity.username), &registration).await?;
    let target = target_account(&st, &auth, &registration, installation.id).await?;
    let installation_id = installation.id;
    // The user grant is for discovery only. Check that this App still owns
    // the same active installation before persisting an execution reference.
    let jwt = sign_jwt(
        &app.client_id,
        &app.private_key,
        chrono::Utc::now().timestamp(),
    )?;
    let details = get_json(
        client()?
            .get(format!(
                "https://api.github.com/app/installations/{installation_id}"
            ))
            .bearer_auth(jwt.as_str()),
    )
    .await?;
    let current = parse_installations(
        &json!({"installations":[details]}),
        app.app_id.parse().map_err(|_| app_error())?,
    )?
    .pop()
    .ok_or_else(denied)?;
    if current.id != installation_id
        || current.subject.github_id != installation.subject.github_id
        || current.selection != installation.selection
        || current.permissions != installation.permissions
    {
        return Err(stale());
    }
    // An Issues-only App can be linked without giving it source-code access.
    let preview = if matches!(
        current.permissions["contents"].as_str(),
        Some("read" | "write" | "admin")
    ) {
        Some(mint(&app, installation_id).await?)
    } else {
        None
    };
    require_registration(&st, Some(&session.identity.username), &registration).await?;
    let (id, version) = save_installation(&st, &auth, &registration, current, target).await?;
    forget_tokens(&st, &id).await;
    if let Some((token, deadline)) = preview {
        cache_token(
            &st,
            &registration.cache_key(&id, version, installation_id),
            &token,
            deadline,
        )
        .await?;
    }
    Ok(Json(
        json!({"id":id,"app_id":registration.id,"installation_id":installation_id}),
    ))
}

type Target = Option<(String, i64)>;

fn find(
    c: &Connection,
    auth: &UnlockedAuth,
    registration: &Registration,
    installation: u64,
) -> AppResult<Target> {
    crate::api::control::verify_session(c, auth)?;
    let actor = &auth.session.identity.username;
    let app_id = &registration.id;
    require_app_owner(c, app_id, actor)?;
    if app_generation(c, app_id)? != registration.generation {
        return Err(stale());
    }
    if !valid_id(app_id) || installation == 0 || installation > i64::MAX as u64 {
        return Err(denied());
    }
    // v26 sealed references predate the metadata table. Reuse only an
    // unambiguous composite identity, never a label or an installation alone.
    let prefix = format!("app-{app_id}-{installation}-");
    let mut query = c.prepare(
        "SELECT k.id,k.version,m.auth_kind,m.app_id,m.installation_id
        FROM project_keys k LEFT JOIN github_account_meta m ON m.account_id=k.id
        WHERE k.kind='github' AND (k.id GLOB ? OR (m.app_id=? AND m.installation_id=?))
        LIMIT 2",
    )?;
    let mut rows = query.query(params![format!("{prefix}*"), app_id, installation as i64])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let id: String = row.get(0)?;
    let version: i64 = row.get(1)?;
    let app: Option<String> = row.get(3)?;
    let install: Option<i64> = row.get(4)?;
    if !id.strip_prefix(&prefix).is_some_and(|s| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    }) || row
        .get::<_, Option<String>>(2)?
        .is_some_and(|k| k != "github_app")
        || app.is_some() != install.is_some()
        || app.as_deref().is_some_and(|a| a != app_id)
        || install.is_some_and(|i| i != installation as i64)
        || rows.next()?.is_some()
    {
        return Err(AppError::Conflict(
            "GitHub App 安装关联不唯一或不一致，请检查账户".into(),
        ));
    }
    require_github_owner(c, &id, actor)?;
    editable(c, &id)?;
    Ok(Some((id, version)))
}

async fn target_account(
    st: &AppState,
    auth: &UnlockedAuth,
    registration: &Registration,
    installation: u64,
) -> AppResult<Target> {
    let auth = auth.clone();
    let registration = registration.clone();
    st.db
        .with_conn(move |c| find(c, &auth, &registration, installation))
        .await
}

async fn save_installation(
    st: &AppState,
    auth: &UnlockedAuth,
    registration: &Registration,
    installation: Installation,
    old: Target,
) -> AppResult<(String, i64)> {
    let auth = auth.clone();
    let registration = registration.clone();
    let app_id = registration.id.clone();
    let prefix = format!("app-{app_id}-{}-", installation.id);
    let id = old
        .as_ref()
        .map(|(id, _)| id.clone())
        .unwrap_or_else(|| format!("{prefix}{}", Uuid::new_v4()));
    let label = format!(
        "GitHub App · @{} · {app_id}/{}",
        installation.login, installation.id
    );
    let reference = Reference {
        app_id: app_id.to_string(),
        installation: installation.id,
    };
    let ciphertext = st
        .vault
        .encrypt(
            aad(&id, "github").as_bytes(),
            &serde_json::to_string(&reference)?,
        )
        .await?;
    if !auth.session.identity.unlocked(st).await {
        return Err(AppError::VaultLocked);
    }
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        if find(&tx,&auth,&registration,installation.id)?!=old{return Err(stale())}
        let actor=&auth.session.identity;
        // A reconnect can change the repositories or rights an existing key
        // would inherit. Require fresh grants only on the changed installation.
        if old.is_some() {
            let prior=tx.query_row("SELECT repository_selection,permissions_json FROM github_account_meta
                WHERE account_id=?", [&id], |row| Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?))).optional()?;
            let same_scope=prior.is_some_and(|(selection,permissions)| {
                selection==installation.selection &&
                serde_json::from_str::<Value>(&permissions).is_ok_and(|p| p==installation.permissions)
            });
            if !same_scope && tx.execute("DELETE FROM access_key_github_grants WHERE account_id=?", [&id])? > 0 {
                audit(&tx,"github.install.grants_revoked",&id,&actor.username)?;
            }
        }
        let collision:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM project_keys WHERE label=? AND id!=?)",
            params![label,id],|r|r.get(0))?;
        let label=if collision{format!("{label} · {}", &id[id.len().saturating_sub(8)..])}else{label};
        let version=tx.query_row(
            "INSERT INTO project_keys(id,kind,label,ciphertext,verified) VALUES(?,'github',?,?,unixepoch())
             ON CONFLICT(id) DO UPDATE SET label=excluded.label,ciphertext=excluded.ciphertext,
             version=version+1,updated=unixepoch(),verified=unixepoch() RETURNING version",
            params![id,label,ciphertext],|r|r.get::<_,i64>(0))?;
        let subject = &installation.subject;
        let orgs = if subject.account_type == "Organization" { json!([subject.github_login]) } else { json!([]) };
        if tx.execute(
            "INSERT INTO github_account_meta(account_id,auth_kind,github_login,installation_id,app_id,
                repository_selection,github_id,avatar_url,account_type,permissions_json,scopes_json,orgs_json,
                verified_at,updated_at)
             VALUES(?,'github_app',?,?,?,?,?,?,?,?,?,?,unixepoch(),unixepoch())
             ON CONFLICT(account_id) DO UPDATE SET github_login=excluded.github_login,
                installation_id=excluded.installation_id,app_id=excluded.app_id,
                repository_selection=excluded.repository_selection,github_id=excluded.github_id,
                avatar_url=excluded.avatar_url,account_type=excluded.account_type,
                permissions_json=excluded.permissions_json,scopes_json=excluded.scopes_json,orgs_json=excluded.orgs_json,
                private_repos_access=0,installation_token_expires_at=NULL,
                rate_limit_remaining=NULL,rate_limit_limit=NULL,rate_limit_reset=NULL,
                last_error=NULL,verified_at=unixepoch(),updated_at=unixepoch()
             WHERE auth_kind='github_app' AND (github_id IS NULL OR github_id=excluded.github_id)
                AND (installation_id IS NULL OR installation_id=excluded.installation_id)
                AND (app_id IS NULL OR app_id=excluded.app_id)",
            params![id, subject.github_login, installation.id as i64, app_id.to_string(), installation.selection,
                subject.github_id,subject.avatar_url,subject.account_type,installation.permissions.to_string(),
                json!(permission_scopes(&installation.permissions)).to_string(),orgs.to_string()],
        )? != 1 {
            return Err(AppError::Conflict("GitHub installation owner changed".into()));
        }
        audit(&tx,"github.install",&id,&actor.username)?;
        tx.commit()?;
        Ok((id,version))
    }).await
}

async fn send(req: reqwest::RequestBuilder) -> AppResult<Response> {
    let response = req
        .timeout(Duration::from_secs(16))
        .send()
        .await
        .map_err(|_| network())?;
    if response.status().is_success() {
        return Ok(response);
    }
    let limited = response
        .headers()
        .get("x-ratelimit-remaining")
        .is_some_and(|v| v == "0");
    Err(AppError::Upstream(
        match response.status().as_u16() {
            401 => "GitHub 授权已失效，请重新连接对应的代码源",
            403 | 429 if limited => "GitHub 请求额度已用完，请稍后再试",
            403 => "GitHub 拒绝访问，请检查安装范围、组织授权和 Contents 只读权限",
            404 => "GitHub 找不到仓库或应用安装，请检查账号、仓库权限及安装范围",
            422 => "GitHub 拒绝了请求，请确认授权范围或仓库设置",
            _ => "GitHub 暂时不可用，请稍后再试",
        }
        .into(),
    ))
}
async fn get_json(req: reqwest::RequestBuilder) -> AppResult<Value> {
    read_json(send(req).await?).await
}
async fn page_json(req: reqwest::RequestBuilder, page: u32, per: u32) -> AppResult<(Value, bool)> {
    if !(1..=10_000).contains(&page) {
        return Err(bad("无效页码"));
    }
    let res = send(req.query(&[("per_page", per), ("page", page)])).await?;
    let more = res
        .headers()
        .get("link")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("rel=\"next\""));
    // Read only the existence of a next page. Never forward credentials to a Link URL.
    Ok((read_json(res).await?, more))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct List {
    key: String,
    page: u32,
}

fn names(value: &Value) -> AppResult<Vec<Value>> {
    Ok(value
        .as_array()
        .ok_or_else(|| bad("GitHub 仓库列表无效"))?
        .iter()
        .filter_map(|row| {
            let name = row["full_name"].as_str()?;
            let (owner, repo) = name.split_once('/')?;
            if !component(owner) || !component(repo) {
                return None;
            }
            Some(json!({
                "repo":name,
                "git_ref":row["default_branch"].as_str().unwrap_or("HEAD"),
                "private":row["private"].as_bool().unwrap_or(true),
            }))
        })
        .collect())
}
fn repo_request(app: bool) -> AppResult<reqwest::RequestBuilder> {
    let client = client()?;
    Ok(if app {
        client.get("https://api.github.com/installation/repositories")
    } else {
        // GitHub rejects combining "type" with visibility or affiliation.
        // Preserve the provider defaults including collaborator & org repos.
        client
            .get("https://api.github.com/user/repos")
            .query(&[("sort", "pushed")])
    })
}
async fn require_source(st: &AppState, auth: &UnlockedAuth, id: &str) -> AppResult<()> {
    let auth = auth.clone();
    let id = id.to_owned();
    st.db
        .with_conn(move |c| {
            crate::api::control::verify_session(c, &auth)?;
            require_github_owner(c, &id, &auth.session.identity.username)
        })
        .await
}

pub(super) async fn repositories(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Query(list): Query<List>,
) -> AppResult<Json<Value>> {
    require_source(&st, &auth, &list.key).await?;
    let key = credential(&st, &list.key, Some("github")).await?;
    let app = list.key.starts_with("app-");
    let req = repo_request(app)?.bearer_auth(key.token.as_str());
    let (value, more) = page_json(req, list.page, PAGE).await?;
    if !list.key.is_empty() {
        require_source(&st, &auth, &list.key).await?;
    }
    let entries = names(if app { &value["repositories"] } else { &value })?;
    if !auth.session.identity.unlocked(&st).await {
        return Err(AppError::VaultLocked);
    }
    Ok(Json(json!({"repos":entries,"more":more})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BranchList {
    #[serde(default)]
    key: String,
    repo: String,
    page: u32,
}

fn branch_names(value: &Value) -> AppResult<Vec<&str>> {
    Ok(value
        .as_array()
        .ok_or_else(|| bad("GitHub 分支列表无效"))?
        .iter()
        .filter_map(|row| row["name"].as_str().filter(|name| valid_ref(name)))
        .collect())
}

pub(super) async fn branches(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Query(list): Query<BranchList>,
) -> AppResult<Json<Value>> {
    if !list
        .repo
        .split_once('/')
        .is_some_and(|(owner, repo)| component(owner) && component(repo))
    {
        return Err(bad("仓库格式需为 owner/repo"));
    }
    let key = if list.key.is_empty() {
        None
    } else {
        require_source(&st, &auth, &list.key).await?;
        Some(credential(&st, &list.key, Some("github")).await?)
    };
    let req = api_get(&client()?, &list.repo, "branches", key.as_ref());
    let (value, more) = page_json(req, list.page, PAGE).await?;
    if !list.key.is_empty() {
        require_source(&st, &auth, &list.key).await?;
    }
    let entries = branch_names(&value)?;
    if !auth.session.identity.unlocked(&st).await {
        return Err(AppError::VaultLocked);
    }
    Ok(Json(json!({"branches":entries,"more":more})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_app(id: &str) -> GitApp {
        GitApp {
            app_id: id.to_owned(),
            slug: format!("app-{id}"),
            client_id: format!("test-client-{id}"),
            client_secret: "test-client-secret".into(),
            private_key: "test-pem".into(),
        }
    }

    async fn store(
        st: &AppState,
        session: String,
        app_id: &str,
        installation: Installation,
    ) -> AppResult<(String, i64)> {
        let actor = lookup(st, session.clone()).await?;
        let (_, registration) = load_app(st, Some(&actor.username), Some(app_id)).await?;
        let auth = UnlockedAuth {
            session: crate::security::auth::AuthSession {
                token_hash: session,
                identity: actor,
            },
        };
        let old = target_account(st, &auth, &registration, installation.id).await?;
        save_installation(st, &auth, &registration, installation, old).await
    }

    fn installation(name: &str) -> Installation {
        Installation {
            id: 3008,
            login: name.into(),
            selection: "selected".into(),
            subject: Subject::parse(&json!({"id": 4321, "login":name})).unwrap(),
            permissions: json!({"contents":"read"}),
        }
    }
    #[test]
    fn app_authorization_never_requests_sso_or_legacy_repo_scope() {
        let v = nonce();
        let s = nonce();
        let redirect = "https://ops.example.org/api/v1/projects/github/callback";
        let u = Url::parse(&authorize("app-client", redirect, &s, &v)).unwrap();
        let params = u.query_pairs().collect::<HashMap<_, _>>();
        assert_eq!(u.host_str(), Some("github.com"));
        assert_eq!(params["redirect_uri"], redirect);
        assert_eq!(params["state"], s);
        assert_eq!(params["code_challenge_method"], "S256");
        assert_ne!(params["code_challenge"], v);
        assert_eq!(params["prompt"], "select_account");
        assert!(!params.contains_key("scope"));
        assert!(!params.contains_key("client_secret"));
        assert_ne!(flow_digest(&s, &v), flow_digest(&s, &nonce()));
    }
    #[test]
    fn only_owned_app_installations_and_safe_metadata_are_selectable() -> AppResult<()> {
        let payload = json!({"installations":[
            {"id":11,"app_id":1,"account":{"login":"org","id":21,"type":"Organization"},"repository_selection":"selected"},
            {"id":22,"app_id":2,"account":{"login":"org"}},
            {"id":33,"app_id":1,"account":{"login":"org"},"suspended_at":"date"},
            {"id":44,"app_id":1,"account":{"login":"../bad"}},
            {"id":55,"app_id":1,"account":{"login":"no-type","id":44}}
        ]});
        let selected = parse_installations(&payload, 1)?;
        assert_eq!(
            serde_json::to_value(selected)?,
            json!([{"id":11,"login":"org","selection":"selected","github_id":21,"github_login":"org",
                "avatar_url":"https://avatars.githubusercontent.com/u/21?v=4","account_type":"Organization",
                "permissions":{}}])
        );
        let payload = json!({"repositories":[
            {"full_name":"team/tool","private":true,"default_branch":"stable","other":"private"},
            {"full_name":"../name"},{"full_name":"a/b/c"},{"html_url":"unknown"}
        ]});
        assert_eq!(
            names(&payload["repositories"])?,
            vec![json!({"repo":"team/tool","git_ref":"stable","private":true})]
        );
        assert!(names(&json!({"error":true})).is_err());
        let refs = json!([{"name":"main"},{"name":"修补/紧急+2"},{"name":"unknown..ref"},{"name":"/invalid"}]);
        assert_eq!(branch_names(&refs)?, vec!["main", "修补/紧急+2"]);
        let user = repo_request(false)?.build().unwrap();
        assert_eq!(
            user.url().as_str(),
            "https://api.github.com/user/repos?sort=pushed"
        );
        let app = repo_request(true)?.build().unwrap();
        assert_eq!(
            app.url().as_str(),
            "https://api.github.com/installation/repositories"
        );
        Ok(())
    }
    #[tokio::test]
    async fn stale_callback_or_racing_exchange_cannot_replace_a_newer_account() -> AppResult<()> {
        let state = GithubState::default();
        let first = Registration::new(&fixture_app("33"), 1);
        let second = Registration::new(&fixture_app("44"), 1);
        let challenge = |name: &str| Step::Authorize {
            digest: name.into(),
        };
        assert_ne!(cookie_name("first"), cookie_name("second"));
        state.put("s", "vault", &first, challenge("first")).await?;
        state.exchange("s", "vault", "first").await?;
        state
            .put("s", "vault", &second, challenge("second"))
            .await?;
        assert!(state.exchange("s", "vault", "first").await.is_err());
        assert!(
            state
                .complete("s", "vault", &first, "first", vec![installation("old")])
                .await
                .is_err()
        );
        assert!(state.exchange("s", "vault", "second").await? == second);
        assert!(
            state
                .complete("s", "vault", &first, "second", vec![installation("wrong")])
                .await
                .is_err()
        );
        assert!(state.exchange("s", "vault", "second").await.is_err());
        state
            .complete("s", "vault", &second, "second", vec![installation("new")])
            .await?;
        assert!(
            state
                .complete("s", "vault", &first, "first", vec![installation("old")])
                .await
                .is_err()
        );
        assert!(state.exchange("s", "vault", "second").await.is_err());
        assert!(state.choose("s", "vault", Some("44"), 12).await.is_err());
        assert!(state.choose("s", "vault", Some("33"), 3008).await.is_err());
        let (selected, account) = state.choose("s", "vault", None, 3008).await?;
        assert!(selected == second);
        assert_eq!(account.login, "new");
        assert!(state.choose("s", "vault", Some("44"), 3008).await.is_err());
        Ok(())
    }
    #[tokio::test]
    async fn installation_selection_bound_to_epoch_session_and_application() -> AppResult<()> {
        let state = GithubState::default();
        let registration = Registration::new(&fixture_app("123"), 1);
        let enter = || Step::Select {
            installations: vec![installation("demo")],
        };
        state.put("mine", "one", &registration, enter()).await?;
        assert!(
            state
                .choose("other", "one", Some("123"), 3008)
                .await
                .is_err()
        );
        assert!(
            state
                .choose("mine", "two", Some("123"), 3008)
                .await
                .is_err()
        );
        state.put("mine", "one", &registration, enter()).await?;
        assert!(
            state
                .choose("mine", "one", Some("456"), 3008)
                .await
                .is_err()
        );
        state.put("mine", "one", &registration, enter()).await?;
        assert!(state.choose("mine", "one", Some("123"), 3008).await.is_ok());
        assert!(
            state
                .choose("mine", "one", Some("123"), 3008)
                .await
                .is_err()
        );
        state.put("mine", "one", &registration, enter()).await?;
        state.flows.lock().await.get_mut("mine").unwrap().deadline = Instant::now();
        assert!(
            state
                .choose("mine", "one", Some("123"), 3008)
                .await
                .is_err()
        );
        Ok(())
    }
    async fn fixture() -> AppResult<(tempfile::TempDir, AppState, UnlockedAuth, CookieJar)> {
        let _dir = tempfile::tempdir().unwrap();
        let mut cfg = crate::config::Config::from_env();
        cfg.data_dir = _dir.path().to_owned();
        let st = AppState::new(cfg, Database::open_in_memory()?);
        let (jar, _) = crate::api::auth::setup(
            State(st.clone()),
            CookieJar::new(),
            Json(crate::security::identity::Credentials {
                username: "owner321".into(),
                password: "test-password-12345".into(),
                ..Default::default()
            }),
        )
        .await?;
        let session = hash_session_token(jar.get(SESSION_COOKIE_NAME).unwrap().value());
        let actor = lookup(&st, session.clone()).await?;
        let auth = UnlockedAuth {
            session: crate::security::auth::AuthSession {
                token_hash: session.clone(),
                identity: actor.clone(),
            },
        };
        Ok((_dir, st, auth, jar))
    }

    #[test]
    fn legacy_install_payloads_require_a_session_selection() -> AppResult<()> {
        let legacy: Connect = serde_json::from_value(json!({}))?;
        assert!(legacy.app_id.is_none());
        let legacy: Select = serde_json::from_value(json!({"installation_id":3008}))?;
        assert!(legacy.app_id.is_none());
        let selected: Select =
            serde_json::from_value(json!({"app_id":"33","installation_id":3008}))?;
        assert_eq!(selected.app_id.as_deref(), Some("33"));
        for invalid in [
            "",
            "0",
            "0001",
            "-99",
            "+1",
            " 33",
            "33*",
            "9223372036854775808",
        ] {
            assert!(!valid_id(invalid));
        }
        Ok(())
    }

    async fn register(st: &AppState, id: &str) -> AppResult<()> {
        let app = fixture_app(id);
        let secret = st
            .vault
            .encrypt(
                format!("opslink:github-app:registration:v2:{id}").as_bytes(),
                &serde_json::to_string(&app)?,
            )
            .await?;
        st.db.with_conn(move|c|{
            c.execute("INSERT INTO github_apps(app_id,client_id,slug,creator,visibility,permissions,secret)
                VALUES(?,?,?,'owner321','private','{}',?)",params![app.app_id,app.client_id,app.slug,secret])?;
            Ok(())
        }).await
    }

    #[tokio::test]
    async fn multiple_apps_scope_selection_accounts_and_cached_tokens_to_one_registration()
    -> AppResult<()> {
        let (_dir, st, auth, _jar) = fixture().await?;
        let session = &auth.session.token_hash;
        let user = auth.session.identity.username.as_str();
        register(&st, "33").await?;
        assert_eq!(overview(&st, &auth).await?["app_id"], "33");
        register(&st, "44").await?;
        assert!(overview(&st, &auth).await?["app_id"].is_null());
        assert!(load_app(&st, Some(user), None).await.is_err());
        assert!(load_app(&st, Some(user), Some("55")).await.is_err());
        let (_, a) = load_app(&st, Some(user), Some("33")).await?;
        let (_, b) = load_app(&st, Some(user), Some("44")).await?;
        let select = || Step::Select {
            installations: vec![installation("shared-login")],
        };
        st.github
            .put(
                session,
                auth.session.identity.grant.as_deref().unwrap(),
                &b,
                select(),
            )
            .await?;
        let pending = overview(&st, &auth).await?;
        assert_eq!(pending["app_id"], "44");
        assert_eq!(pending["installations"][0]["id"], 3008);
        assert!(!pending.to_string().contains("test-client-secret"));
        assert!(
            install(
                State(st.clone()),
                auth.clone(),
                Json(Select {
                    app_id: Some("33".into()),
                    installation_id: 3008
                })
            )
            .await
            .is_err()
        );
        let (ka, va) = store(&st, session.clone(), "33", installation("shared-login")).await?;
        let (kb, vb) = store(&st, session.clone(), "44", installation("shared-login")).await?;
        assert_ne!(ka, kb);
        let deadline = Instant::now() + Duration::from_secs(60);
        cache_token(&st, &a.cache_key(&ka, va, 3008), "fixture-a", deadline).await?;
        cache_token(&st, &b.cache_key(&kb, vb, 3008), "fixture-b", deadline).await?;
        assert_eq!(
            credential(&st, &ka, Some("github")).await?.token.as_str(),
            "fixture-a"
        );
        assert_eq!(
            credential(&st, &kb, Some("github")).await?.token.as_str(),
            "fixture-b"
        );
        // Rebinding B cannot preserve its grants on a scope increase or revoke A's.
        st.db
            .with_conn(|c| {
                c.execute(
                    "INSERT INTO access_key_github_grants(key_kind,key_id,account_id)
                SELECT 'workspace','fixture-key',account_id FROM github_account_meta",
                    [],
                )?;
                Ok(())
            })
            .await?;
        let mut expanded = installation("shared-login");
        expanded.selection = "all".into();
        let (replaced, current) = store(&st, session.clone(), "44", expanded).await?;
        assert_eq!(replaced, kb);
        assert_eq!(current, vb + 1);
        st.db.with_conn(|c|{
            let ids=c.prepare("SELECT app_id FROM access_key_github_grants JOIN github_account_meta USING(account_id)")?
                .query_map([],|row|row.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(ids,["33"]);
            Ok(())
        }).await?;
        cache_token(&st, &b.cache_key(&kb, current, 3008), "fixture-b", deadline).await?;
        assert_eq!(
            credential(&st, &kb, Some("github")).await?.token.as_str(),
            "fixture-b"
        );
        // An authenticated App B reference cannot be used as App A, even on a cache hit.
        let wrong = json!({"app_id":"44","installation":3008}).to_string();
        assert!(installation_token(&st, &ka, va, &wrong).await.is_err());
        let before = target_account(&st, &auth, &b, 3008).await?;
        st.db
            .with_conn(|c| {
                c.execute(
                    "UPDATE github_apps SET version=version+1 WHERE app_id='44'",
                    [],
                )?;
                Ok(())
            })
            .await?;
        assert!(
            overview(&st, &auth).await?["installations"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(
            save_installation(&st, &auth, &b, installation("shared-login"), before)
                .await
                .is_err()
        );
        assert!(require_registration(&st, Some(user), &b).await.is_err());
        // The test PEM cannot sign. A cache miss must fail locally without network I/O.
        assert!(credential(&st, &kb, Some("github")).await.is_err());
        assert_eq!(
            credential(&st, &ka, Some("github")).await?.token.as_str(),
            "fixture-a"
        );
        Ok(())
    }

    #[tokio::test]
    async fn project_install_and_short_lived_token_never_link_identities() -> AppResult<()> {
        let (_dir, st, auth, jar) = fixture().await?;
        let actor = &auth.session.identity;
        let session = auth.session.token_hash.clone();
        let epoch = actor.grant.as_deref().unwrap();
        let app_secret=st.vault.encrypt(b"opslink:github-app:registration:v1",
            &json!({"app_id":"33","slug":"test-app","client_id":"fixture-client","client_secret":"secret-fixture","private_key":"test-pem"}).to_string()
        ).await?;
        st.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO github_registration(id,secret) VALUES(1,?)",
                    [app_secret],
                )?;
                Ok(())
            })
            .await?;
        let (_, registration) = load_app(&st, Some(&actor.username), Some("33")).await?;
        // Cancellation consumes the pending state but never consumes the OpsLink session.
        st.github
            .put(
                &session,
                epoch,
                &registration,
                Step::Authorize {
                    digest: flow_digest("expected", "verifier"),
                },
            )
            .await?;
        let pending = jar.add(flow_cookie(&st, "expected", "verifier".into(), TTL));
        let result = callback(
            State(st.clone()),
            pending.clone(),
            Query(Callback {
                state: "expected".into(),
                code: String::new(),
            }),
        )
        .await;
        assert_eq!(result.headers()["location"], "/#github=failed");
        assert!(lookup(&st, session.clone()).await?.unlocked(&st).await);
        assert!(
            st.github
                .choose(&session, epoch, Some("33"), 3008)
                .await
                .is_err()
        );
        st.github
            .put(
                &session,
                epoch,
                &registration,
                Step::Authorize {
                    digest: flow_digest("expected", "verifier"),
                },
            )
            .await?;
        assert!(
            finish(
                &st,
                &pending,
                Callback {
                    state: "different".into(),
                    code: "invalid".into()
                }
            )
            .await
            .is_err()
        );
        st.github
            .put(
                &session,
                epoch,
                &registration,
                Step::Select {
                    installations: vec![installation("demo")],
                },
            )
            .await?;
        let info = overview(&st, &auth).await?;
        assert_eq!(info["app_id"], "33");
        assert_eq!(info["slug"], "test-app");
        assert_eq!(
            info["install_url"],
            "https://github.com/apps/test-app/installations/new"
        );
        assert_eq!(info["installations"][0]["id"], 3008);
        assert!(!info.to_string().contains("secret-fixture"));
        assert!(!info.to_string().contains("test-pem"));
        // Rendering a forged installation id in a local UI cannot connect it.
        assert!(
            install(
                State(st.clone()),
                auth.clone(),
                Json(Select {
                    app_id: None,
                    installation_id: 100
                })
            )
            .await
            .is_err()
        );
        assert!(
            store(&st, "missing-session".into(), "33", installation("demo"))
                .await
                .is_err()
        );
        st.db.with_conn(|c|{
            c.execute("INSERT INTO project_keys(id,kind,label,ciphertext) VALUES('manual','github','GitHub App · @demo','manual-fixture')",[])?;
            Ok(())
        }).await?;
        let (id, version) = store(&st, session.clone(), "33", installation("demo")).await?;
        assert_eq!(version, 1);
        st.db.with_conn(|c|{
            assert_eq!(c.execute("DELETE FROM project_keys WHERE id='manual' AND ciphertext='manual-fixture'",[])?,1);
            Ok(())
        }).await?;
        let mut swapped = installation("demo");
        swapped.subject.github_id += 1;
        assert!(store(&st, session.clone(), "33", swapped).await.is_err());
        let (next, version) = store(&st, session.clone(), "33", installation("newname")).await?;
        assert_eq!(id, next);
        assert_eq!(version, 2);
        let cache_id = registration.cache_key(&id, version, 3008);
        cache_token(
            &st,
            &cache_id,
            "test-access-token",
            Instant::now() + Duration::from_secs(60),
        )
        .await?;
        let credential = credential(&st, &id, Some("github")).await?;
        assert_eq!(credential.token.as_str(), "test-access-token");
        forget_tokens(&st, &id).await;
        assert!(!st.github.tokens.lock().await.contains_key(&cache_id));
        cache_token(
            &st,
            "test",
            "test-private-value",
            Instant::now() + Duration::from_secs(10),
        )
        .await?;
        let cipher = st
            .github
            .tokens
            .lock()
            .await
            .get("test")
            .unwrap()
            .cipher
            .clone();
        assert!(!cipher.contains("test-private-value"));
        assert_eq!(
            st.vault.decrypt(b"test", &cipher).await?.as_str(),
            "test-private-value"
        );
        st.db.with_conn(|c|{
            let (count,label,encrypted,version):(i64,String,String,i64)=c.query_row(
                "SELECT (SELECT count(*) FROM sso_links),label,ciphertext,version FROM project_keys",
                [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))
            )?;
            assert_eq!(count,0);
            assert_eq!(version,2);
            assert!(label.contains("@newname"));
            assert!(!encrypted.contains("installation"));
            c.execute("DELETE FROM project_keys",[])?;
            Ok(())
        }).await?;
        assert_ne!(
            id,
            store(&st, session.clone(), "33", installation("demo"))
                .await?
                .0
        );
        st.vault.lock().await;
        assert!(
            store(&st, session, "33", installation("demo"))
                .await
                .is_err()
        );
        assert!(st.vault.decrypt(b"test", &cipher).await.is_err());
        Ok(())
    }

    #[test]
    fn malformed_or_near_expiry_installation_tokens_are_rejected() -> AppResult<()> {
        for mut bad in [
            json!([]),
            json!(null),
            json!({"access_token":"invalid token"}),
            json!({"error":"invalid_grant"}),
        ] {
            assert!(take_token(&mut bad).is_err());
        }
        let mut oauth = json!({"access_token":"user-test","refresh_token":"refresh-test"});
        let token = take_token(&mut oauth)?;
        assert_eq!(token.as_str(), "user-test");
        assert!(!oauth.to_string().contains("test"));
        let mut payload = json!({
            "token":"test-installation-token","permissions":{"contents":"read"},
            "expires_at":"2026-06-12T12:00:00Z"
        });
        let expiry = chrono::DateTime::parse_from_rfc3339("2026-06-12T12:00:00Z")
            .unwrap()
            .timestamp();
        assert!(parse_installation_token(payload.clone(), expiry - 119).is_err());
        let (token, deadline) = parse_installation_token(payload.clone(), expiry - 3600)?;
        assert!(deadline <= Instant::now() + Duration::from_secs(600));
        assert!(deadline > Instant::now() + Duration::from_secs(590));
        assert_eq!(token.as_str(), "test-installation-token");
        payload["permissions"]["contents"] = json!("write");
        assert!(parse_installation_token(payload, expiry - 3600).is_err());
        Ok(())
    }

    #[test]
    fn invalid_pem_never_echoes_material() {
        let error = sign_jwt(
            "client",
            "-----BEGIN RSA PRIVATE KEY-----\nnot-a-key\n-----END RSA PRIVATE KEY-----",
            0,
        )
        .unwrap_err();
        assert!(!error.to_string().contains("not-a-key"));
    }

    #[test]
    #[ignore = "optional: uses the system OpenSSL CLI for a new, ephemeral application fixture"]
    fn ephemeral_app_signature_is_interoperable() {
        use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
        let output = std::process::Command::new("openssl")
            .args(["genrsa", "2048"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let pem = Zeroizing::new(String::from_utf8(output.stdout).unwrap());
        let token = sign_jwt("Iv1.demo", &pem, 2000).unwrap();
        let (data, signature) = token.rsplit_once('.').unwrap();
        let der = STANDARD
            .decode(
                pem.lines()
                    .filter(|line| !line.starts_with("-----"))
                    .collect::<String>(),
            )
            .unwrap();
        let key = if pem.contains("BEGIN RSA") {
            RsaKeyPair::from_der(&der)
        } else {
            RsaKeyPair::from_pkcs8(&der)
        }
        .unwrap();
        let pubkey = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, key.public().as_ref());
        pubkey
            .verify(data.as_bytes(), &B64.decode(signature).unwrap())
            .unwrap();
        let payload: Value =
            serde_json::from_slice(&B64.decode(data.split_once('.').unwrap().1).unwrap()).unwrap();
        assert_eq!(payload, json!({"iss":"Iv1.demo","iat":1940,"exp":2480}));
    }
}
