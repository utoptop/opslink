//! GitHub OAuth App repository grants. This flow has its own client, callback,
//! state and vault credential. No sign-in identity or GitHub App installation
//! is linked. Pending grants expire in memory and are lost on restart.
use super::*;
use crate::api::control::verify_session;
use axum::{
    extract::{Query, rejection::QueryRejection},
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rand::Rng;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
    time::Instant,
};
use url::Url;

const CALLBACK: &str = "/api/v1/github/oauth/callback";
const TOKEN_ENDPOINT: &str = "https://github.com/login/oauth/access_token";
const TTL: Duration = Duration::from_secs(300);
const MAX_PENDING: usize = 256;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/github/oauth", get(info).post(start))
        .route("/github/oauth/callback", get(callback))
}

struct Config {
    id: String,
    secret: Zeroizing<String>,
    redirect: String,
}

fn invalid() -> AppError {
    bad("GitHub OAuth 授权无效或已过期，请重新发起授权")
}

fn redirect_uri(public: Option<&str>, explicit: Option<&str>) -> Option<String> {
    let mut u = Url::parse(explicit.or(public)?).ok()?;
    if !(u.scheme() == "https"
        || (u.scheme() == "http"
            && matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))))
        || !u.has_host()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || u.path() != if explicit.is_some() { CALLBACK } else { "/" }
    {
        return None;
    }
    if let Some(public) = public {
        let origin = Url::parse(public).ok()?;
        if u.origin() != origin.origin()
            || origin.path() != "/"
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
        {
            return None;
        }
    }
    u.set_path(CALLBACK);
    Some(u.into())
}

impl Config {
    fn overlaps(&self, id: Option<&str>, secret: Option<&str>) -> bool {
        id == Some(self.id.as_str()) || secret == Some(self.secret.as_str())
    }
}

async fn config(st: &AppState) -> Option<Config> {
    let cfg = Config {
        id: env("OPSLINK_GITHUB_CLIENT_ID")?,
        secret: Zeroizing::new(env("OPSLINK_GITHUB_CLIENT_SECRET")?),
        redirect: redirect_uri(
            env("OPSLINK_PUBLIC_URL").as_deref(),
            env("OPSLINK_GITHUB_REDIRECT_URI").as_deref(),
        )?,
    };
    if !cfg
        .id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || cfg.overlaps(
            env("OPSLINK_GITHUB_SSO_CLIENT_ID").as_deref(),
            env("OPSLINK_GITHUB_SSO_CLIENT_SECRET").as_deref(),
        )
        || cfg.overlaps(
            env("OPSLINK_GITHUB_APP_CLIENT_ID").as_deref(),
            env("OPSLINK_GITHUB_APP_CLIENT_SECRET").as_deref(),
        )
    {
        return None;
    }
    // Resource OAuth must be independent of every registration, including
    // Apps owned by other administrators and the legacy singleton.
    let apps = crate::api::catalog::app_list(st).await.ok()?;
    for registration in apps {
        if cfg.overlaps(registration["client_id"].as_str(), None) { return None; }
        let app = crate::api::catalog::github_app(st, registration["app_id"].as_str()?).await.ok()?;
        if cfg.overlaps(Some(&app.client_id), Some(&app.client_secret)) { return None; }
    }
    Some(cfg)
}

async fn info(State(st): State<AppState>, _: UnlockedAuth) -> Json<Value> {
    let cfg = config(&st).await;
    Json(json!({"enabled":cfg.is_some(),"redirect_uri":cfg.map(|v|v.redirect)}))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Request {
    private_repos: bool,
    account_id: Option<String>,
    version: Option<i64>,
}

struct Pending {
    digest: blake3::Hash,
    verifier: Zeroizing<String>,
    deadline: Instant,
    request: Request,
}

// Only one pending flow per browser session. Use a process-local map so a
// verifier never travels in a cookie, database export, redirect, or URL.
static FLOWS: LazyLock<Mutex<HashMap<String, Pending>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn nonce() -> String {
    let mut random = [0u8; 32];
    rand::rng().fill_bytes(&mut random);
    B64.encode(random)
}

fn digest(cfg: &Config, auth: &UnlockedAuth, state: &str) -> AppResult<blake3::Hash> {
    let mut h = blake3::Hasher::new();
    for value in [
        "github-resource-oauth-v1",
        &cfg.id,
        &cfg.redirect,
        cfg.secret.as_str(),
        &auth.session.token_hash,
        &auth.session.identity.username,
        auth.session.identity.grant.as_deref().ok_or_else(invalid)?,
        state,
    ] {
        h.update(&(value.len() as u64).to_be_bytes());
        h.update(value.as_bytes());
    }
    Ok(h.finalize())
}

fn begin(cfg: &Config, auth: &UnlockedAuth, request: Request) -> AppResult<String> {
    let state = nonce();
    let verifier = Zeroizing::new(nonce());
    let mut url =
        Url::parse("https://github.com/login/oauth/authorize").expect("fixed OAuth endpoint");
    url.query_pairs_mut()
        .append_pair("client_id", &cfg.id)
        .append_pair("redirect_uri", &cfg.redirect)
        .append_pair("prompt", "select_account")
        .append_pair(
            "scope",
            if request.private_repos {
                "read:user repo"
            } else {
                "read:user"
            },
        )
        .append_pair("state", &state)
        .append_pair("code_challenge_method", "S256")
        .append_pair(
            "code_challenge",
            &B64.encode(Sha256::digest(verifier.as_bytes())),
        );
    let mut flows = FLOWS.lock().map_err(|_| invalid())?;
    let now = Instant::now();
    flows.retain(|_, f| f.deadline > now);
    let session = &auth.session.token_hash;
    if flows.len() >= MAX_PENDING && !flows.contains_key(session) {
        return Err(invalid());
    }
    flows.insert(
        session.clone(),
        Pending {
            digest: digest(cfg, auth, &state)?,
            verifier,
            request,
            deadline: now + TTL,
        },
    );
    Ok(url.into())
}

fn consume(cfg: &Config, auth: &UnlockedAuth, state: &str) -> AppResult<Pending> {
    if state.len() != 43 {
        return Err(invalid());
    }
    let expected = digest(cfg, auth, state)?;
    let mut flows = FLOWS.lock().map_err(|_| invalid())?;
    let session = &auth.session.token_hash;
    if !flows
        .get(session)
        .is_some_and(|f| f.digest == expected && f.deadline > Instant::now())
    {
        return Err(invalid());
    }
    flows.remove(session).ok_or_else(invalid)
}

async fn validate(st: &AppState, auth: &UnlockedAuth, req: &Request) -> AppResult<()> {
    let auth = auth.clone();
    let account = req.account_id.clone();
    let version = req.version;
    st.db
        .with_conn(move |c| {
            verify_session(c, &auth)?;
            match (account, version) {
                (None, None) => Ok(()),
                (Some(id), Some(v))
                    if infer_auth_kind(&id) == "oauth"
                        && require_github_owner(c, &id, &auth.session.identity.username).is_ok()
                        && c.prepare_cached(
                            "SELECT 1 FROM project_keys WHERE id=? AND kind='github' AND version=?",
                        )?
                        .exists(params![id, v])? =>
                {
                    Ok(())
                }
                _ => Err(invalid()),
            }
        })
        .await
}

async fn start(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<Request>,
) -> AppResult<impl IntoResponse> {
    let cfg = config(&st)
        .await
        .ok_or_else(|| bad("请先配置独立的 GitHub OAuth 资源应用"))?;
    validate(&st, &auth, &req).await?;
    let url = begin(&cfg, &auth, req)?;
    Ok(([("Cache-Control", "no-store")], Json(json!({"url":url}))))
}

pub(super) fn scope_matches<'a>(scopes: impl Iterator<Item = &'a str>, private: bool) -> bool {
    let mut user = false;
    let mut repo = false;
    for scope in scopes {
        match scope {
            "read:user" => user = true,
            "repo" => repo = true,
            _ => return false,
        }
    }
    user && repo == private
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Callback {
    code: String,
    state: String,
    error: Option<String>,
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    token_type: String,
    scope: String,
}

async fn finish(
    st: &AppState,
    auth: UnlockedAuth,
    cfg: Config,
    query: Callback,
    endpoint: &str,
) -> AppResult<()> {
    // Consume before any network I/O, including on a denial or malformed code.
    let pending = consume(&cfg, &auth, &query.state)?;
    let code = Zeroizing::new(query.code);
    if query.error.is_some()
        || code.is_empty()
        || code.len() > 512
        || !code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err(invalid());
    }
    validate(st, &auth, &pending.request).await?;
    let mut response = http_client()?
        .post(endpoint)
        .header("Accept", "application/json")
        .form(&[
            ("client_id", cfg.id.as_str()),
            ("client_secret", cfg.secret.as_str()),
            ("redirect_uri", cfg.redirect.as_str()),
            ("code", code.as_str()),
            ("code_verifier", pending.verifier.as_str()),
        ])
        .send()
        .await
        .map_err(|_| invalid())?;
    if !response.status().is_success() {
        return Err(invalid());
    }
    let mut data = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| invalid())? {
        if data.len() + chunk.len() > 16384 {
            return Err(invalid());
        }
        data.extend_from_slice(&chunk);
    }
    let token: Token = serde_json::from_slice(&data).map_err(|_| invalid())?;
    let raw = Zeroizing::new(token.access_token);
    let private_repos = pending.request.private_repos;
    if !token.token_type.eq_ignore_ascii_case("bearer")
        || !raw.starts_with("gho_")
        || !scope_matches(
            token.scope.split([',', ' ']).filter(|s| !s.is_empty()),
            private_repos,
        )
    {
        return Err(invalid());
    }
    accounts::save_token(
        st,
        auth,
        pending.request.account_id,
        pending.request.version,
        raw,
        accounts::TokenSource::OAuth { private_repos },
    )
    .await?;
    Ok(())
}

async fn callback(
    State(st): State<AppState>,
    auth: Result<UnlockedAuth, AppError>,
    query: Result<Query<Callback>, QueryRejection>,
) -> Response {
    let result = tokio::time::timeout(Duration::from_secs(60), async {
        let Query(query) = query.map_err(|_| invalid())?;
        let auth = auth?;
        let cfg = config(&st).await.ok_or_else(invalid)?;
        finish(&st, auth, cfg, query, TOKEN_ENDPOINT).await
    })
    .await;
    let next = if matches!(result, Ok(Ok(()))) {
        "/#github=oauth_connected"
    } else {
        "/#github=oauth_failed"
    };
    (
        [
            ("Cache-Control", "no-store"),
            ("Referrer-Policy", "no-referrer"),
        ],
        Redirect::to(next),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{
        auth::{AuthSession, SESSION_COOKIE_NAME},
        identity::{Credentials, Identity, lookup},
    };
    use axum::Form;
    use axum_extra::extract::cookie::CookieJar;
    use std::sync::Arc;

    fn fixture() -> Config {
        Config {
            id: "resource-client".into(),
            secret: Zeroizing::new("fixture-secret".into()),
            redirect: redirect_uri(Some("https://ops.example.org"), None).unwrap(),
        }
    }

    fn open(auth: &UnlockedAuth, request: Request) -> HashMap<String, String> {
        let url = begin(&fixture(), auth, request).unwrap();
        assert!(!url.contains("fixture-secret"));
        let auth_url = Url::parse(&url).unwrap();
        assert_eq!(
            auth_url.origin().ascii_serialization(),
            "https://github.com"
        );
        let p: HashMap<_, _> = auth_url.query_pairs().into_owned().collect();
        assert!(!p.contains_key("code_verifier"));
        assert_eq!(p["code_challenge_method"], "S256");
        p
    }

    #[test]
    fn requires_dedicated_client_exact_callback_and_one_time_session_bound_state() {
        let cfg = fixture();
        assert!(cfg.overlaps(Some("resource-client"), None));
        assert!(cfg.overlaps(None, Some("fixture-secret")));
        assert!(!cfg.overlaps(Some("sso-client"), Some("other")));
        assert!(redirect_uri(None, Some(&cfg.redirect)).is_some());
        assert!(redirect_uri(Some("https://another.example.org"), Some(&cfg.redirect)).is_none());
        assert!(redirect_uri(Some("http://ops.example.org"), None).is_none());
        assert!(
            redirect_uri(
                None,
                Some("https://ops.example.org/api/v1/auth/sso/github/callback")
            )
            .is_none()
        );
        assert!(redirect_uri(Some("http://127.0.0.1:3000/"), None).is_some());
        let auth = UnlockedAuth {
            session: AuthSession {
                token_hash: "fixture-session".into(),
                identity: Identity {
                    username: "owner".into(),
                    role: "admin".into(),
                    grant: Some("epoch".into()),
                },
            },
        };
        let first = open(&auth, Request::default());
        assert_eq!(first["scope"], "read:user");
        let second = open(
            &auth,
            Request {
                private_repos: true,
                ..Default::default()
            },
        );
        assert_eq!(second["scope"], "read:user repo");
        assert!(consume(&cfg, &auth, &first["state"]).is_err());
        let state = &second["state"];
        let mut other = auth.clone();
        other.session.token_hash = "other-session".into();
        assert!(consume(&cfg, &other, state).is_err());
        other = auth.clone();
        other.session.identity.grant = Some("new-epoch".into());
        assert!(consume(&cfg, &other, state).is_err());
        let changed = Config {
            id: "other-client".into(),
            ..fixture()
        };
        assert!(consume(&changed, &auth, state).is_err());
        let pending = consume(&cfg, &auth, state).unwrap();
        assert_eq!(
            B64.encode(Sha256::digest(pending.verifier.as_bytes())),
            second["code_challenge"]
        );
        assert!(consume(&cfg, &auth, state).is_err());
        let expired = open(&auth, Request::default());
        FLOWS
            .lock()
            .unwrap()
            .get_mut(&auth.session.token_hash)
            .unwrap()
            .deadline = Instant::now();
        assert!(consume(&cfg, &auth, &expired["state"]).is_err());
    }

    #[tokio::test]
    async fn loopback_exchange_checks_pkce_scopes_and_pinned_identity_without_linking_sso()
    -> AppResult<()> {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = crate::config::Config::from_env();
        settings.data_dir = dir.path().into();
        let st = AppState::new(settings, Database::open_in_memory()?);
        let (jar, _) = crate::api::auth::setup(
            State(st.clone()),
            CookieJar::new(),
            Json(Credentials {
                username: "resource-admin".into(),
                password: "oauth-fixture-passphrase".into(),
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
        let challenges = Arc::new(Mutex::new(HashMap::<String, String>::new()));
        let expected = challenges.clone();
        let app = Router::new()
            .route("/token",post(move |Form(form):Form<HashMap<String,String>>| async move {
                assert_eq!(form["client_id"], "resource-client");
                assert!(form["client_secret"]=="fixture-secret");
                assert_eq!(form["redirect_uri"],fixture().redirect);
                let code = &form["code"];
                let challenge = expected.lock().unwrap().remove(code).unwrap();
                assert_eq!(B64.encode(Sha256::digest(form["code_verifier"].as_bytes())),challenge);
                let scope = if code == "expanded" { "read:user,repo" } else { "read:user" };
                Json(json!({"token_type":"bearer","access_token":format!("gho_fixture_{code}"),"scope":scope}))
            }))
            .route("/user",get(|headers: HeaderMap| async move {
                let token = headers["authorization"].to_str().unwrap();
                let id = if token.ends_with("wrong") {92} else {91};
                let scope = if token.ends_with("unexpected") {"read:user,repo"} else {"read:user"};
                ([("x-oauth-scopes",scope)],Json(json!({"id":id,"login":"octo-demo"})))
            }))
            .route("/user/repos",get(||async {Json(json!([]))}))
            .route("/user/orgs",get(||async {Json(json!([]))}));
        let sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", sock.local_addr().unwrap());
        let _guard = lock_test_github_api_base(base.clone()).await;
        let server = tokio::spawn(async move { axum::serve(sock, app).await.unwrap() });
        let endpoint = format!("{base}/token");
        let exchange = |code: &str, account: Option<String>| {
            let grant = open(
                &auth,
                Request {
                    private_repos: false,
                    version: account.as_ref().map(|_| 1),
                    account_id: account,
                },
            );
            challenges
                .lock()
                .unwrap()
                .insert(code.into(), grant["code_challenge"].clone());
            let query = Callback {
                state: grant["state"].clone(),
                code: code.into(),
                error: None,
            };
            finish(&st, auth.clone(), fixture(), query, &endpoint)
        };
        for code in ["expanded", "unexpected"] {
            assert!(exchange(code, None).await.is_err());
        }
        assert!(st.db.with_conn(list_accounts_conn).await?.is_empty());
        exchange("first", None).await?;
        let accounts = st.db.with_conn(list_accounts_conn).await?;
        let row = &accounts[0];
        assert_eq!(row["auth_kind"], "oauth");
        assert_eq!(row["github_id"], 91);
        assert!(!row.to_string().contains("gho_fixture"));
        let id = row["account_id"].as_str().unwrap().to_string();
        assert_eq!(
            exchange("wrong", Some(id.clone()))
                .await
                .unwrap_err()
                .code(),
            "GITHUB_IDENTITY_MISMATCH"
        );
        exchange("rotated", Some(id.clone())).await?;
        let credential = crate::api::projects::credential(&st, &id, Some("github")).await?;
        assert_eq!(credential.version, 2);
        assert!(credential.token.as_str() == "gho_fixture_rotated");
        st.db
            .with_conn(|c| {
                assert_eq!(
                    c.query_row("SELECT count(*) FROM sso_links", [], |r| r.get::<_, i64>(0))?,
                    0
                );
                let cipher: String =
                    c.query_row("SELECT ciphertext FROM project_keys", [], |r| r.get(0))?;
                assert!(!cipher.contains("gho_fixture"));
                Ok(())
            })
            .await?;
        server.abort();
        Ok(())
    }
}
