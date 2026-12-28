//! Standard MCP OAuth 2.1 Authorization Server & Protected Resource Metadata (OpsLink 3.4.0).
//!
//! Implements:
//! - RFC 9728: OAuth 2.0 Protected Resource Metadata (`/.well-known/oauth-protected-resource`)
//! - RFC 8414: OAuth 2.0 Authorization Server Metadata (`/.well-known/oauth-authorization-server` + OpenID alias)
//! - RFC 7591: OAuth 2.0 Dynamic Client Registration (`POST /oauth/register`)
//! - MCP 2025-11-25 Client ID Metadata Documents (CIMD) for `https://` client_id URLs
//! - OAuth 2.1 Authorization Code + PKCE S256 (`GET /oauth/authorize` SPA + `/api/v1/oauth/authorize/*`)
//! - RFC 8707: Resource Indicators validation
//! - OAuth 2.1 Token Issuance & Refresh Rotation (`POST /oauth/token`)
//! - RFC 7009: Token Revocation (`POST /oauth/revoke`)
//! - Standard Streamable HTTP MCP transport on `/mcp` and `/api/v1/client/mcp`

mod grant;
pub(super) use grant::{Authorization, recheck};

use super::{
    Key, SCOPES, access_center, active, authenticate_headers, bad, origin, protocol, unauthorized,
};
use crate::{
    error::{AppError, AppResult},
    security::{
        auth::{UnlockedAuth, hash_session_token},
        proxy::{ProxyScope, apply_to_builder_async},
    },
    state::AppState,
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as URL64},
};
use rand::Rng;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    time::Duration,
};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

const ACCESS_TOKEN_TTL_SECS: i64 = 3600; // 1 hour
const REFRESH_TOKEN_TTL_SECS: i64 = 30 * 86400; // 30 days
const AUTH_CODE_TTL_SECS: i64 = 300; // 5 minutes
const MAX_CIMD_BYTES: usize = 32 * 1024;

fn random_prefixed(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    format!("{prefix}{}", URL64.encode(bytes))
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn pkce_s256(verifier: &str) -> String {
    URL64.encode(Sha256::digest(verifier.as_bytes()))
}

fn valid_code_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn valid_code_challenge(v: &str) -> bool {
    URL64.decode(v).is_ok_and(|bytes| bytes.len() == 32)
}

/// Resolve canonical origin for OAuth metadata & WWW-Authenticate headers.
/// Always prefers configured `OPSLINK_PUBLIC_URL`; falls back to request `Host` only when unset.
pub(crate) fn resolve_origin(headers: &HeaderMap) -> String {
    let configured = origin();
    if configured.starts_with("https://") || configured.starts_with("http://") {
        return configured;
    }
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| {
            !h.is_empty()
                && h.len() < 256
                && !h
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || c == '/')
        })
        .unwrap_or("localhost:8080");

    let forwarded_proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s == "http" || s == "https");

    let scheme = forwarded_proto.unwrap_or_else(|| {
        let lower = host.to_ascii_lowercase();
        if lower.starts_with("localhost")
            || lower.starts_with("127.0.0.1")
            || lower.starts_with("[::1]")
        {
            "http".to_string()
        } else {
            "https".to_string()
        }
    });
    format!("{scheme}://{host}")
}

fn all_oauth_scopes() -> Vec<String> {
    let mut out = vec!["mcp:tools".to_string()];
    for s in SCOPES {
        out.push((*s).to_string());
    }
    out
}

pub(crate) fn with_mcp_cors(mut response: Response) -> Response {
    let h = response.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, DELETE, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Mcp-Method, Mcp-Name, Last-Event-ID",
        ),
    );
    h.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static(
            "WWW-Authenticate, Mcp-Session-Id, Mcp-Protocol-Version, X-Request-Id",
        ),
    );
    response
}

async fn cors_options() -> Response {
    with_mcp_cors(StatusCode::NO_CONTENT.into_response())
}

pub(crate) fn mcp_unauthorized_response(
    headers: &HeaderMap,
    resource_path: &str,
    had_auth_header: bool,
) -> Response {
    let base = resolve_origin(headers);
    let normalized_path = if resource_path.starts_with('/') {
        resource_path
    } else {
        "/mcp"
    };
    let metadata_url = format!("{base}/.well-known/oauth-protected-resource{normalized_path}");
    let www_auth = if had_auth_header {
        format!(
            "Bearer realm=\"OpsLink MCP\", error=\"invalid_token\", error_description=\"Access token is invalid or expired\", resource_metadata=\"{metadata_url}\", scope=\"mcp:tools\""
        )
    } else {
        format!(
            "Bearer realm=\"OpsLink MCP\", resource_metadata=\"{metadata_url}\", scope=\"mcp:tools\""
        )
    };
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "http_status": 401,
            "code": "UNAUTHORIZED",
            "error_code": "UNAUTHORIZED",
            "execution_status": "failed",
            "error": "Authorization required. Complete OAuth 2.1 login or provide a valid OpsLink Bearer token.",
            "resource_metadata": metadata_url,
        })),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&www_auth) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
    }
    with_mcp_cors(resp)
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut resp = (
        status,
        Json(json!({
            "error": error,
            "error_description": description,
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    with_mcp_cors(resp)
}

/// Public routes mounted at root (`/mcp`, `/.well-known/*`, `/oauth/*`).
pub fn public_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/mcp",
            post(mcp_root_post)
                .get(mcp_root_get)
                .delete(mcp_root_delete)
                .options(cors_options),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_root).options(cors_options),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*rest}",
            get(protected_resource_subpath).options(cors_options),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata).options(cors_options),
        )
        .route(
            "/.well-known/oauth-authorization-server/{*rest}",
            get(authorization_server_metadata).options(cors_options),
        )
        .route(
            "/.well-known/openid-configuration",
            get(authorization_server_metadata).options(cors_options),
        )
        .route(
            "/oauth/register",
            post(register_client).options(cors_options),
        )
        .route("/oauth/token", post(token_endpoint).options(cors_options))
        .route("/oauth/revoke", post(revoke_endpoint).options(cors_options))
        .layer(DefaultBodyLimit::max(64 * 1024))
}

/// Authenticated admin routes mounted under `/api/v1` via `client_api::routes()`.
pub(super) fn admin_routes() -> Router<AppState> {
    Router::new()
        .route("/oauth/authorize/inspect", post(authorize_inspect))
        .route("/oauth/authorize/decision", post(authorize_decision))
        .route(
            "/access-center/oauth/clients",
            get(list_oauth_clients).post(create_manual_oauth_client),
        )
        .route(
            "/access-center/oauth/clients/{id}",
            delete(delete_oauth_client),
        )
        .route(
            "/access-center/oauth/clients/{id}/revoke-tokens",
            post(revoke_client_tokens),
        )
        .route(
            "/access-center/oauth/keys/{id}/revoke-tokens",
            post(revoke_key_tokens),
        )
}

// ---------------------------------------------------------------------------
// Standard Streamable HTTP MCP handlers (`/mcp` and `/api/v1/client/mcp`)
// ---------------------------------------------------------------------------

async fn handle_mcp_post(
    st: &AppState,
    headers: &HeaderMap,
    resource_path: &str,
    body: Bytes,
) -> Response {
    let had_auth = headers.contains_key(header::AUTHORIZATION);
    let key = match authenticate_headers(st, headers, resource_path).await {
        Ok(k) => k,
        Err(AppError::Unauthorized(_)) => {
            return mcp_unauthorized_response(headers, resource_path, had_auth);
        }
        Err(e) => return with_mcp_cors(e.into_response()),
    };
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return with_mcp_cors(protocol::parse_error()),
    };
    let resp = match protocol::mcp(st, &key, headers, parsed).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    };
    with_mcp_cors(resp)
}

async fn handle_mcp_get(st: &AppState, headers: &HeaderMap, resource_path: &str) -> Response {
    let had_auth = headers.contains_key(header::AUTHORIZATION);
    match authenticate_headers(st, headers, resource_path).await {
        Ok(_) => {
            let mut resp = StatusCode::METHOD_NOT_ALLOWED.into_response();
            resp.headers_mut().insert(
                header::ALLOW,
                HeaderValue::from_static("POST, DELETE, OPTIONS"),
            );
            with_mcp_cors(resp)
        }
        Err(AppError::Unauthorized(_)) => {
            mcp_unauthorized_response(headers, resource_path, had_auth)
        }
        Err(e) => with_mcp_cors(e.into_response()),
    }
}

async fn handle_mcp_delete(st: &AppState, headers: &HeaderMap, resource_path: &str) -> Response {
    let had_auth = headers.contains_key(header::AUTHORIZATION);
    match authenticate_headers(st, headers, resource_path).await {
        Ok(_) => with_mcp_cors(StatusCode::NO_CONTENT.into_response()),
        Err(AppError::Unauthorized(_)) => {
            mcp_unauthorized_response(headers, resource_path, had_auth)
        }
        Err(e) => with_mcp_cors(e.into_response()),
    }
}

async fn mcp_root_post(State(st): State<AppState>, h: HeaderMap, body: Bytes) -> Response {
    handle_mcp_post(&st, &h, "/mcp", body).await
}

async fn mcp_root_get(State(st): State<AppState>, h: HeaderMap) -> Response {
    handle_mcp_get(&st, &h, "/mcp").await
}

async fn mcp_root_delete(State(st): State<AppState>, h: HeaderMap) -> Response {
    handle_mcp_delete(&st, &h, "/mcp").await
}

pub(super) async fn mcp_legacy_post(
    State(st): State<AppState>,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    handle_mcp_post(&st, &h, "/api/v1/client/mcp", body).await
}

pub(super) async fn mcp_legacy_get(State(st): State<AppState>, h: HeaderMap) -> Response {
    handle_mcp_get(&st, &h, "/api/v1/client/mcp").await
}

pub(super) async fn mcp_legacy_delete(State(st): State<AppState>, h: HeaderMap) -> Response {
    handle_mcp_delete(&st, &h, "/api/v1/client/mcp").await
}

pub(super) async fn mcp_legacy_options() -> Response {
    cors_options().await
}

// ---------------------------------------------------------------------------
// RFC 9728 Protected Resource Metadata & RFC 8414 Authorization Server Metadata
// ---------------------------------------------------------------------------

fn protected_resource_doc(base: &str, path: &str) -> Response {
    let resource_path = match path.trim_matches('/') {
        "" | "mcp" => "/mcp",
        "api/v1/client/mcp" => "/api/v1/client/mcp",
        other => {
            if other.starts_with("api/v1/client/mcp") {
                "/api/v1/client/mcp"
            } else {
                "/mcp"
            }
        }
    };
    let doc = json!({
        "resource": format!("{base}{resource_path}"),
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": all_oauth_scopes(),
        "resource_name": "OpsLink MCP Server",
        "resource_documentation": base,
    });
    with_mcp_cors(Json(doc).into_response())
}

async fn protected_resource_root(headers: HeaderMap) -> Response {
    protected_resource_doc(&resolve_origin(&headers), "mcp")
}

async fn protected_resource_subpath(headers: HeaderMap, Path(rest): Path<String>) -> Response {
    protected_resource_doc(&resolve_origin(&headers), &rest)
}

async fn authorization_server_metadata(headers: HeaderMap) -> Response {
    let base = resolve_origin(&headers);
    let doc = json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "revocation_endpoint": format!("{base}/oauth/revoke"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": all_oauth_scopes(),
        "client_id_metadata_document_supported": true,
        "service_documentation": base,
    });
    with_mcp_cors(Json(doc).into_response())
}

// ---------------------------------------------------------------------------
// Redirect URI validation (HTTPS, loopback HTTP, or desktop custom scheme)
// ---------------------------------------------------------------------------

fn validate_redirect_uri(raw: &str) -> Result<String, &'static str> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 2048 || s.chars().any(char::is_control) {
        return Err("Redirect URI is empty or invalid");
    }
    let url = Url::parse(s).map_err(|_| "Redirect URI is not a valid URL")?;
    if url.fragment().is_some() {
        return Err("Redirect URI must not contain a fragment");
    }
    let scheme = url.scheme().to_ascii_lowercase();
    match scheme.as_str() {
        "https" => {
            if url.host_str().is_none() {
                return Err("HTTPS redirect URI must include a host");
            }
            Ok(s.to_string())
        }
        "http" => {
            let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
            if matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]") {
                Ok(s.to_string())
            } else {
                Err("HTTP redirect URIs are only allowed for localhost / 127.0.0.1 / [::1]")
            }
        }
        // Reject dangerous browser schemes
        "javascript" | "data" | "file" | "vbscript" | "blob" | "about" | "ftp" => {
            Err("Disallowed redirect URI scheme")
        }
        // Allow RFC 8252 native/desktop app custom schemes (e.g. antigravity://, cursor://, vscode://, claude://, chatgpt://)
        _ => {
            if scheme.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.')
            }) && scheme.len() >= 2
            {
                Ok(s.to_string())
            } else {
                Err("Invalid custom redirect URI scheme")
            }
        }
    }
}

// ---------------------------------------------------------------------------
// RFC 7591 Dynamic Client Registration (`POST /oauth/register`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RegisterClientRequest {
    client_name: Option<String>,
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    client_uri: Option<String>,
    #[serde(default)]
    logo_uri: Option<String>,
}

async fn register_client(State(st): State<AppState>, body: Bytes) -> Response {
    if st.client_traffic.allow("oauth:dcr".into(), 30).is_err() {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "Too many client registrations. Retry shortly.",
        );
    }
    let req: RegisterClientRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "Expected valid JSON client registration metadata",
            );
        }
    };
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 16 {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "Provide between 1 and 16 redirect_uris",
        );
    }
    let mut clean_uris = Vec::with_capacity(req.redirect_uris.len());
    for uri in &req.redirect_uris {
        match validate_redirect_uri(uri) {
            Ok(v) => {
                if !clean_uris.contains(&v) {
                    clean_uris.push(v);
                }
            }
            Err(msg) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", msg),
        }
    }

    let auth_method = req
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("none")
        .trim()
        .to_string();
    if !matches!(
        auth_method.as_str(),
        "none" | "client_secret_post" | "client_secret_basic"
    ) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "token_endpoint_auth_method must be none, client_secret_post, or client_secret_basic",
        );
    }

    let grant_types = req
        .grant_types
        .unwrap_or_else(|| vec!["authorization_code".into(), "refresh_token".into()]);
    if !grant_types.iter().any(|g| g == "authorization_code")
        || grant_types
            .iter()
            .any(|g| !matches!(g.as_str(), "authorization_code" | "refresh_token"))
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "grant_types must include authorization_code",
        );
    }
    let response_types = req.response_types.unwrap_or_else(|| vec!["code".into()]);
    if response_types.is_empty() || response_types.iter().any(|r| r != "code") {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "response_types must include code",
        );
    }

    let raw_name = req
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("MCP Client");
    let client_name: String = raw_name
        .chars()
        .filter(|c| !c.is_control())
        .take(96)
        .collect();
    let client_uri = req
        .client_uri
        .as_deref()
        .map(str::trim)
        .filter(|u| Url::parse(u).is_ok_and(|p| matches!(p.scheme(), "https" | "http")))
        .unwrap_or("")
        .to_string();
    let logo_uri = req
        .logo_uri
        .as_deref()
        .map(str::trim)
        .filter(|u| Url::parse(u).is_ok_and(|p| p.scheme() == "https"))
        .unwrap_or("")
        .to_string();
    let Ok(scope) = grant::scopes(req.scope.as_deref().unwrap_or("mcp:tools")) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "Unsupported OAuth scope",
        );
    };

    let client_id = random_prefixed("omc_");
    let raw_secret = if auth_method == "none" {
        None
    } else {
        Some(random_prefixed("oms_"))
    };
    let secret_hash = raw_secret.as_deref().map(hash_session_token);
    let now = chrono::Utc::now().timestamp();

    let cid = client_id.clone();
    let cname = client_name.clone();
    let uris_json = serde_json::to_string(&clean_uris).unwrap_or_else(|_| "[]".into());
    let grants_json = serde_json::to_string(&grant_types).unwrap_or_else(|_| "[]".into());
    let resps_json = serde_json::to_string(&response_types).unwrap_or_else(|_| "[]".into());
    let am = auth_method.clone();
    let curi = client_uri.clone();
    let luri = logo_uri.clone();
    let sc = scope.clone();

    let saved = st
        .db
        .with_conn(move |c| {
            // Opportunistically prune unused stale DCR clients (> 7 days old with no tokens/codes)
            let _ = c.execute(
                "DELETE FROM oauth_clients \
                 WHERE registration_source='dcr' AND created_at < unixepoch() - 604800 \
                   AND last_used_at IS NULL \
                   AND NOT EXISTS(SELECT 1 FROM oauth_tokens t WHERE t.client_id=oauth_clients.client_id) \
                   AND NOT EXISTS(SELECT 1 FROM oauth_auth_codes a WHERE a.client_id=oauth_clients.client_id)",
                [],
            );
            c.execute(
                "INSERT INTO oauth_clients(\
                    client_id, client_name, client_secret_hash, redirect_uris_json, \
                    grant_types_json, response_types_json, token_endpoint_auth_method, \
                    registration_source, client_uri, logo_uri, scope, created_at\
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,'dcr',?8,?9,?10,?11)",
                params![
                    cid, cname, secret_hash, uris_json, grants_json, resps_json, am, curi, luri, sc, now
                ],
            )?;
            Ok(())
        })
        .await;

    if let Err(e) = saved {
        tracing::error!(error = %e, "Failed to register OAuth client");
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Failed to persist OAuth client registration",
        );
    }

    let mut payload = json!({
        "client_id": client_id,
        "client_id_issued_at": now,
        "client_name": client_name,
        "redirect_uris": clean_uris,
        "grant_types": grant_types,
        "response_types": response_types,
        "token_endpoint_auth_method": auth_method,
        "scope": scope,
    });
    if !client_uri.is_empty() {
        payload["client_uri"] = json!(client_uri);
    }
    if !logo_uri.is_empty() {
        payload["logo_uri"] = json!(logo_uri);
    }
    if let Some(sec) = raw_secret {
        payload["client_secret"] = json!(sec);
        payload["client_secret_expires_at"] = json!(0);
    }

    let mut resp = (StatusCode::CREATED, Json(payload)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    with_mcp_cors(resp)
}

// ---------------------------------------------------------------------------
// Client lookup + MCP 2025-11-25 Client ID Metadata Document (CIMD) resolution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct OAuthClientRecord {
    client_id: String,
    client_name: String,
    client_secret_hash: Option<String>,
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: String,
    registration_source: String,
    client_uri: String,
    logo_uri: String,
    scope: String,
}

fn load_oauth_client_conn(c: &Connection, client_id: &str) -> AppResult<Option<OAuthClientRecord>> {
    let row = c
        .query_row(
            "SELECT client_id, client_name, client_secret_hash, redirect_uris_json, \
                    token_endpoint_auth_method, registration_source, client_uri, logo_uri, scope \
             FROM oauth_clients WHERE client_id = ?",
            [client_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                ))
            },
        )
        .optional()?;
    Ok(row.map(
        |(id, name, sec, uris_json, auth_method, src, curi, luri, scope)| OAuthClientRecord {
            client_id: id,
            client_name: name,
            client_secret_hash: sec,
            redirect_uris: serde_json::from_str(&uris_json).unwrap_or_default(),
            token_endpoint_auth_method: auth_method,
            registration_source: src,
            client_uri: curi,
            logo_uri: luri,
            scope,
        },
    ))
}

fn is_safe_public_cimd_url(raw: &str) -> Option<Url> {
    let url = Url::parse(raw).ok()?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host_str()?;
    if host.eq_ignore_ascii_case("localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return None;
    }
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        let disallowed = match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_unspecified()
                    || v4.is_multicast()
            }
            IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
        };
        if disallowed {
            return None;
        }
    }
    if url.path().is_empty() || url.path() == "/" {
        return None;
    }
    Some(url)
}

async fn resolve_or_fetch_client(st: &AppState, client_id: &str) -> AppResult<OAuthClientRecord> {
    let cid = client_id.to_string();
    if let Some(existing) = st
        .db
        .with_conn(move |c| load_oauth_client_conn(c, &cid))
        .await?
    {
        return Ok(existing);
    }

    // Try Client ID Metadata Document (CIMD) when client_id is an HTTPS URL
    let Some(url) = is_safe_public_cimd_url(client_id) else {
        return Err(bad(
            "Unknown OAuth client_id. Register via /oauth/register or in Access Center.",
        ));
    };

    let http = apply_to_builder_async(
        st,
        reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(8))
            .user_agent(concat!("OpsLink/", env!("CARGO_PKG_VERSION"))),
        ProxyScope::SsoAuth,
    )
    .await?
    .build()
    .map_err(|_| AppError::Upstream("Failed to build CIMD HTTP client".into()))?;

    let resp = http
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|_| bad("Failed to fetch Client ID Metadata Document"))?;
    if !resp.status().is_success() {
        return Err(bad("Client ID Metadata Document returned non-200 status"));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|_| bad("Failed to read Client ID Metadata Document"))?;
    if bytes.len() > MAX_CIMD_BYTES {
        return Err(bad("Client ID Metadata Document exceeds 32 KiB limit"));
    }
    let doc: Value = serde_json::from_slice(&bytes)
        .map_err(|_| bad("Invalid JSON in Client ID Metadata Document"))?;
    if doc["client_id"].as_str() != Some(client_id) {
        return Err(bad(
            "CIMD client_id field does not match requested client_id URL",
        ));
    }
    let raw_uris = doc["redirect_uris"]
        .as_array()
        .ok_or_else(|| bad("CIMD missing redirect_uris array"))?;
    let mut redirect_uris = Vec::new();
    for item in raw_uris.iter().take(16) {
        if let Some(u) = item.as_str() {
            let valid = validate_redirect_uri(u).map_err(bad)?;
            redirect_uris.push(valid);
        }
    }
    if redirect_uris.is_empty() {
        return Err(bad("CIMD contains no valid redirect_uris"));
    }
    let client_name: String = doc["client_name"]
        .as_str()
        .unwrap_or(client_id)
        .chars()
        .filter(|c| !c.is_control())
        .take(96)
        .collect();
    let client_uri = doc["client_uri"].as_str().unwrap_or("").to_string();
    let logo_uri = doc["logo_uri"].as_str().unwrap_or("").to_string();
    let scope = grant::scopes(doc["scope"].as_str().unwrap_or("mcp:tools"))?;

    let rec = OAuthClientRecord {
        client_id: client_id.to_string(),
        client_name: client_name.clone(),
        client_secret_hash: None,
        redirect_uris: redirect_uris.clone(),
        token_endpoint_auth_method: "none".to_string(),
        registration_source: "cimd".to_string(),
        client_uri: client_uri.clone(),
        logo_uri: logo_uri.clone(),
        scope: scope.clone(),
    };
    let cid = rec.client_id.clone();
    let uris_json = serde_json::to_string(&redirect_uris)?;
    let now = chrono::Utc::now().timestamp();
    st.db
        .with_conn(move |c| {
            c.execute(
                "INSERT INTO oauth_clients(\
                    client_id, client_name, client_secret_hash, redirect_uris_json, \
                    grant_types_json, response_types_json, token_endpoint_auth_method, \
                    registration_source, client_uri, logo_uri, scope, created_at\
                 ) VALUES(?1,?2,NULL,?3,'[\"authorization_code\",\"refresh_token\"]','[\"code\"]','none','cimd',?4,?5,?6,?7) \
                 ON CONFLICT(client_id) DO UPDATE SET \
                    client_name=excluded.client_name, redirect_uris_json=excluded.redirect_uris_json, \
                    client_uri=excluded.client_uri, logo_uri=excluded.logo_uri, scope=excluded.scope",
                params![cid, client_name, uris_json, client_uri, logo_uri, scope, now],
            )?;
            Ok(())
        })
        .await?;

    Ok(rec)
}

// ---------------------------------------------------------------------------
// Admin Authorization Consent Inspect & Decision APIs (UnlockedAuth)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AuthorizeInspectRequest {
    client_id: String,
    redirect_uri: String,
    #[serde(default)]
    response_type: String,
    #[serde(default)]
    #[allow(dead_code)]
    state: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: String,
    #[serde(default)]
    resource: String,
}

fn validate_authorize_params(
    client: &OAuthClientRecord,
    redirect_uri: &str,
    response_type: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    resource: &str,
    expected_origin: &str,
) -> AppResult<()> {
    if response_type != "code" {
        return Err(bad("Unsupported response_type; only 'code' is supported"));
    }
    if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return Err(bad("redirect_uri is not registered for this OAuth client"));
    }
    if code_challenge_method != "S256" || !valid_code_challenge(code_challenge) {
        return Err(bad("A valid PKCE S256 code challenge is required"));
    }
    grant::resource(resource, expected_origin)?;
    Ok(())
}

fn detect_client_brand(name: &str, redirect_uri: &str) -> &'static str {
    let combined = format!(
        "{} {}",
        name.to_ascii_lowercase(),
        redirect_uri.to_ascii_lowercase()
    );
    if combined.contains("chatgpt") || combined.contains("openai") {
        "chatgpt"
    } else if combined.contains("antigravity") || combined.contains("gemini") {
        "antigravity"
    } else if combined.contains("claude") || combined.contains("anthropic") {
        "claude"
    } else if combined.contains("cursor") {
        "cursor"
    } else if combined.contains("codex") {
        "codex"
    } else if combined.contains("vscode") || combined.contains("copilot") {
        "vscode"
    } else {
        "mcp"
    }
}

async fn authorize_inspect(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    headers: HeaderMap,
    Json(req): Json<AuthorizeInspectRequest>,
) -> AppResult<Json<Value>> {
    let expected_origin = resolve_origin(&headers);
    let client = resolve_or_fetch_client(&st, req.client_id.trim()).await?;
    if client.registration_source == "manual" {
        let owner=auth.session.identity.username.clone();
        let cid=client.client_id.clone();
        st.db.with_conn(move |c| grant::verify_owner(c,&cid,&owner)).await?;
    }
    validate_authorize_params(
        &client,
        req.redirect_uri.trim(),
        req.response_type.trim(),
        req.code_challenge.trim(),
        req.code_challenge_method.trim(),
        req.resource.trim(),
        &expected_origin,
    )?;

    let brand = detect_client_brand(&client.client_name, req.redirect_uri.trim());
    let scope = grant::requested(&client.scope, &req.scope)?;
    let resource = grant::resource(req.resource.trim(), &expected_origin)?;
    let owner=auth.session.identity.username.clone();
    let mut overview = access_center::overview_value(&st, auth).await?;
    let mut keys=overview["keys"].take();
    let requested=scope.clone();
    overview["keys"] = st.db.with_conn(move |c| {
        if let Some(rows)=keys.as_array_mut() {
            rows.retain_mut(|row| {
                if row["kind"]!="client" || row["status"]!="active" {return false;}
                let Some(id)=row["id"].as_str() else {return false};
                let Some(version)=row["version"].as_i64() else {return false};
                let Ok(key)=grant::preview(c,id,&requested,&owner,version) else {return false};
                row["effective_tools"]=json!(super::catalog::effective_tools(&key));
                row["scopes"]=json!(key.scopes);
                row["host_ids"]=json!(key.hosts);
                true
            });
        }
        Ok(keys)
    }).await?;
    for preset in ["readonly", "standard", "full"] {
        let role = access_center::HostRoleConfig {
            preset: preset.into(),
            tools: vec![],
        };
        let mut tools = grant::tools(&scope, &role);
        overview["host_presets"][preset]["tools"] = json!(tools);
        if tools.iter().any(|tool| super::catalog::queues_host_tool(tool)) {
            tools.extend(["request_wait".to_owned(), "request_status".to_owned()]);
        }
        overview["host_presets"][preset]["effective_tools"] = json!(tools);
    }
    // Do not send unrelated request history, including decrypted arguments,
    // to the consent page.
    if let Some(fields) = overview.as_object_mut() {
        fields.retain(|name, _| {
            matches!(
                name.as_str(),
                "unattended"
                    | "workspaces"
                    | "hosts"
                    | "cloud_accounts"
                    | "github_accounts"
                    | "keys"
                    | "host_presets"
            )
        });
    }

    Ok(Json(json!({
        "client": {
            "client_id": client.client_id,
            "client_name": client.client_name,
            "brand": brand,
            "registration_source": client.registration_source,
            "token_endpoint_auth_method": client.token_endpoint_auth_method,
            "redirect_uri": req.redirect_uri.trim(),
            "client_uri": client.client_uri,
            "logo_uri": client.logo_uri,
            "requested_scope": scope,
            "resource": resource,
            "pkce_enabled": !req.code_challenge.trim().is_empty(),
        },
        "overview": overview,
    })))
}

#[derive(Debug, Deserialize)]
struct AuthorizeDecisionRequest {
    approved: bool,
    client_id: String,
    redirect_uri: String,
    #[serde(default)]
    response_type: String,
    #[serde(default)]
    #[allow(dead_code)]
    state: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: String,
    #[serde(default)]
    resource: String,
    /// Bind directly to an existing active `client_keys.id`.
    #[serde(default)]
    existing_key_id: Option<String>,
    existing_key_version: Option<i64>,
    /// Or create a fresh Access Key atomically with host/cloud/GitHub/unattended grants.
    #[serde(default)]
    new_key: Option<access_center::SaveAccessKeyRequest>,
}

fn build_redirect(base_uri: &str, params_list: &[(&str, &str)]) -> AppResult<String> {
    let mut url = Url::parse(base_uri).map_err(|_| bad("Invalid redirect_uri"))?;
    {
        let mut qp = url.query_pairs_mut();
        for (k, v) in params_list {
            if !v.is_empty() {
                qp.append_pair(k, v);
            }
        }
    }
    Ok(url.into())
}

async fn authorize_decision(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    headers: HeaderMap,
    Json(req): Json<AuthorizeDecisionRequest>,
) -> AppResult<Json<Value>> {
    let expected_origin = resolve_origin(&headers);
    let client = resolve_or_fetch_client(&st, req.client_id.trim()).await?;
    if client.registration_source == "manual" {
        let owner=auth.session.identity.username.clone();
        let cid=client.client_id.clone();
        st.db.with_conn(move |c| grant::verify_owner(c,&cid,&owner)).await?;
    }
    validate_authorize_params(
        &client,
        req.redirect_uri.trim(),
        req.response_type.trim(),
        req.code_challenge.trim(),
        req.code_challenge_method.trim(),
        req.resource.trim(),
        &expected_origin,
    )?;

    if !req.approved {
        let mut q = vec![
            ("error", "access_denied"),
            ("error_description", "Authorization denied by administrator"),
        ];
        if !req.state.is_empty() {
            q.push(("state", req.state.as_str()));
        }
        let redirect_to = build_redirect(req.redirect_uri.trim(), &q)?;
        return Ok(Json(
            json!({ "approved": false, "redirect_to": redirect_to }),
        ));
    }

    let raw_code = random_prefixed("oma_");
    let grant = Authorization {
        owner: auth.session.identity.username.clone(),
        admin_session: auth.session.token_hash.clone(),
        admin_epoch: auth
            .session
            .identity
            .grant
            .clone()
            .ok_or(AppError::VaultLocked)?,
        client_id: client.client_id,
        code_hash: hash_session_token(&raw_code),
        redirect: req.redirect_uri.trim().to_string(),
        challenge: req.code_challenge.trim().to_string(),
        resource: grant::resource(req.resource.trim(), &expected_origin)?,
        scope: grant::requested(&client.scope, &req.scope)?,
        version: req.existing_key_version,
    };
    let key_id = match (req.existing_key_id, req.new_key) {
        (Some(id), None) if !id.is_empty() && grant.version.is_some() => {
            st.db
                .with_conn(move |c| {
                    let tx = c.unchecked_transaction()?;
                    grant.save(&tx, &id)?;
                    tx.commit()?;
                    Ok(id)
                })
                .await?
        }
        (None, Some(mut create_req)) if grant.version.is_none() => {
            if create_req.name.trim().is_empty() {
                create_req.name = format!("{} · MCP", client.client_name);
            }
            grant::prepare_key(&mut create_req, &grant.scope)?;
            let created = access_center::save_client_key_with_consent(
                st.clone(),
                auth,
                None,
                create_req,
                Some(grant),
            )
            .await?;
            created.0["id"]
                .as_str()
                .ok_or_else(|| AppError::Internal("Created key missing id".into()))?
                .to_string()
        }
        _ => return Err(bad("Select one versioned existing key or one new key")),
    };

    let mut q = vec![("code", raw_code.as_str())];
    if !req.state.is_empty() {
        q.push(("state", req.state.as_str()));
    }
    let redirect_to = build_redirect(req.redirect_uri.trim(), &q)?;

    Ok(Json(json!({
        "approved": true,
        "key_id": key_id,
        "redirect_to": redirect_to,
    })))
}

// ---------------------------------------------------------------------------
// OAuth 2.1 Token Endpoint (`POST /oauth/token`) & Revocation (`POST /oauth/revoke`)
// ---------------------------------------------------------------------------

fn parse_form_or_json(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<HashMap<String, String>, &'static str> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ct.starts_with("application/json")
        || (!ct.contains("x-www-form-urlencoded") && body.starts_with(b"{"))
    {
        let v: Value = serde_json::from_slice(body).map_err(|_| "Invalid JSON token request")?;
        let obj = v.as_object().ok_or("Expected JSON object")?;
        let mut map = HashMap::new();
        for (k, val) in obj {
            let value = val.as_str().ok_or("OAuth parameters must be strings")?;
            map.insert(k.clone(), value.to_owned());
        }
        return Ok(map);
    }
    let mut map = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(body) {
        if map.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err("Duplicate OAuth parameter");
        }
    }
    Ok(map)
}

fn extract_basic_client_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Basic "))?;
    let decoded = B64_STD.decode(raw.trim()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (id, secret) = text.split_once(':')?;
    let dec = |part: &str| {
        url::form_urlencoded::parse(format!("x={part}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .unwrap_or_else(|| part.to_string())
    };
    Some((dec(id), dec(secret)))
}

fn verify_client_secret(client: &OAuthClientRecord, provided: Option<&str>, basic: bool) -> bool {
    let method = if basic {
        "client_secret_basic"
    } else if provided.is_some() {
        "client_secret_post"
    } else {
        "none"
    };
    if client.token_endpoint_auth_method != method {
        return false;
    }
    match client.client_secret_hash.as_deref() {
        None => method == "none",
        Some(expected_hash) => {
            let Some(raw) = provided.filter(|s| !s.is_empty()) else {
                return false;
            };
            let actual = hash_session_token(raw);
            ct_eq(expected_hash, &actual)
        }
    }
}

async fn token_endpoint(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    if st.client_traffic.allow("oauth:token".into(), 120).is_err() {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "Too many token requests",
        );
    }
    let params_map = match parse_form_or_json(&headers, &body) {
        Ok(m) => m,
        Err(msg) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", msg),
    };
    let grant_type = params_map
        .get("grant_type")
        .map(String::as_str)
        .unwrap_or("");
    let basic = extract_basic_client_auth(&headers);
    let client_id = params_map
        .get("client_id")
        .cloned()
        .or_else(|| basic.as_ref().map(|(id, _)| id.clone()))
        .unwrap_or_default();
    let client_secret = params_map
        .get("client_secret")
        .cloned()
        .or_else(|| basic.as_ref().map(|(_, s)| s.clone()));

    if client_id.is_empty() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "Missing client_id",
        );
    }

    if headers.get_all(header::AUTHORIZATION).iter().count() > 1
        || (headers.contains_key(header::AUTHORIZATION) && basic.is_none())
        || basic
            .as_ref()
            .is_some_and(|(id, _)| id != &client_id || params_map.contains_key("client_secret"))
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "Conflicting client credentials",
        );
    }
    let is_basic = basic.is_some();
    let expected_origin = resolve_origin(&headers);
    let requested_scope = params_map.get("scope").cloned().unwrap_or_default();
    let requested_resource = params_map.get("resource").cloned().unwrap_or_default();
    match grant_type {
        "authorization_code" => {
            let code = params_map.get("code").map(String::as_str).unwrap_or("");
            let redirect_uri = params_map
                .get("redirect_uri")
                .map(String::as_str)
                .unwrap_or("");
            let code_verifier = params_map
                .get("code_verifier")
                .map(String::as_str)
                .unwrap_or("");
            if code.is_empty() {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "Missing code");
            }
            let code_hash = hash_session_token(code);
            let cid = client_id.clone();
            let redir = redirect_uri.to_string();
            let verifier = code_verifier.to_string();
            let secret_opt = client_secret.clone();

            let result = st
                .db
                .with_conn(move |c| {
                    let Some(client) = load_oauth_client_conn(c, &cid)? else {
                        return Ok(Err((
                            StatusCode::UNAUTHORIZED,
                            "invalid_client",
                            "Unknown client_id",
                        )));
                    };
                    if !verify_client_secret(&client, secret_opt.as_deref(), is_basic) {
                        return Ok(Err((
                            StatusCode::UNAUTHORIZED,
                            "invalid_client",
                            "Client authentication failed",
                        )));
                    }
                    let row = c
                        .query_row(
                            "SELECT client_id, key_id, redirect_uri, code_challenge, code_challenge_method, \
                                    scope, resource, created_by, used_at, expires_at \
                             FROM oauth_auth_codes WHERE code_hash = ?",
                            [&code_hash],
                            |r| {
                                Ok((
                                    r.get::<_, String>(0)?,
                                    r.get::<_, String>(1)?,
                                    r.get::<_, String>(2)?,
                                    r.get::<_, String>(3)?,
                                    r.get::<_, String>(4)?,
                                    r.get::<_, String>(5)?,
                                    r.get::<_, String>(6)?,
                                    r.get::<_, String>(7)?,
                                    r.get::<_, Option<i64>>(8)?,
                                    r.get::<_, i64>(9)?,
                                ))
                            },
                        )
                        .optional()?;
                    let Some((
                        stored_cid,
                        key_id,
                        stored_redir,
                        stored_challenge,
                        stored_method,
                        scope,
                        stored_resource,
                        owner,
                        used_at,
                        expires_at,
                    )) = row
                    else {
                        return Ok(Err((
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "Invalid or expired authorization code",
                        )));
                    };

                    let now = chrono::Utc::now().timestamp();
                    if expires_at <= now || stored_cid != cid {
                        return Ok(Err((
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "Authorization code expired or client mismatch",
                        )));
                    }
                    if !redir.is_empty() && redir != stored_redir {
                        return Ok(Err((
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "redirect_uri mismatch",
                        )));
                    }
                    if stored_method != "S256" || !valid_code_verifier(&verifier)
                        || !ct_eq(&pkce_s256(&verifier), &stored_challenge)
                    {
                        return Ok(Err((StatusCode::BAD_REQUEST, "invalid_grant", "PKCE verification failed")));
                    }
                    if !grant::matches_resource(&stored_resource, &requested_resource, &expected_origin) {
                        return Ok(Err((StatusCode::BAD_REQUEST, "invalid_target", "Resource differs from consent")));
                    }
                    if used_at.is_some() {
                        revoke_family(c, &key_id, &owner, &cid, &code_hash, "oauth_code_replay")?;
                        return Ok(Err((StatusCode::BAD_REQUEST, "invalid_grant", "Authorization code already used")));
                    }
                    if grant::verify_owner(c,&cid,&owner).is_err() {
                        return Ok(Err((StatusCode::BAD_REQUEST, "invalid_grant", "Invalid grant owner")));
                    }
                    let Ok((scope, expires)) = grant::lifetime(c, &key_id, &owner, &scope, &requested_scope) else {
                        return Ok(Err((StatusCode::BAD_REQUEST, "invalid_grant", "Invalid key or requested scope")));
                    };

                    let token_id = Uuid::new_v4().to_string();
                    let access_token = random_prefixed("omo_");
                    let can_refresh: bool = c.query_row(
                        "SELECT EXISTS(SELECT 1 FROM oauth_clients c, json_each(c.grant_types_json) g
                         WHERE c.client_id=? AND g.value='refresh_token')", [&cid], |r| r.get(0)
                    )?;
                    let refresh_token = can_refresh.then(|| random_prefixed("omr_"));
                    let access_hash = hash_session_token(&access_token);
                    let refresh_hash = refresh_token.as_deref().map(hash_session_token);
                    let access_exp = (now + ACCESS_TOKEN_TTL_SECS).min(expires);
                    let refresh_exp = if can_refresh { (now + REFRESH_TOKEN_TTL_SECS).min(expires) } else { access_exp };

                    let tx = c.unchecked_transaction()?;
                    let marked = tx.execute(
                        "UPDATE oauth_auth_codes SET used_at = ?1 WHERE code_hash = ?2 AND used_at IS NULL",
                        params![now, code_hash],
                    )?;
                    if marked != 1 {
                        return Ok(Err((
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "Authorization code already consumed",
                        )));
                    }
                    tx.execute(
                        "INSERT INTO oauth_tokens(\
                            id, access_token_hash, refresh_token_hash, client_id, key_id, owner, \
                            scope, resource, code_hash, access_expires_at, refresh_expires_at, created_at\
                         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                        params![
                            token_id,
                            access_hash,
                            refresh_hash,
                            cid,
                            key_id,
                            owner,
                            scope,
                            stored_resource,
                            code_hash,
                            access_exp,
                            refresh_exp,
                            now
                        ],
                    )?;
                    tx.execute(
                        "UPDATE oauth_clients SET last_used_at = ?1 WHERE client_id = ?2",
                        params![now, cid],
                    )?;
                    super::audit_with_details(&tx, &key_id, &owner, "oauth_issue", None, "ok",
                        json!({"client_id":cid,"scope":scope,"resource":stored_resource,"expires":access_exp}))?;
                    tx.commit()?;

                    let mut result = json!({
                        "access_token": access_token,
                        "token_type": "Bearer",
                        "expires_in": access_exp - now,
                        "scope": scope,
                    });
                    if let Some(refresh_token) = refresh_token {
                        result["refresh_token"] = json!(refresh_token);
                    }
                    Ok(Ok(result))
                })
                .await;

            match result {
                Ok(Ok(payload)) => {
                    let mut resp = (StatusCode::OK, Json(payload)).into_response();
                    resp.headers_mut()
                        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    resp.headers_mut()
                        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
                    with_mcp_cors(resp)
                }
                Ok(Err((st, code, desc))) => oauth_error(st, code, desc),
                Err(_) => oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Token issuance failed",
                ),
            }
        }
        "refresh_token" => {
            let rt = params_map
                .get("refresh_token")
                .map(String::as_str)
                .unwrap_or("");
            if !rt.starts_with("omr_") {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "Invalid refresh_token",
                );
            }
            let rt_hash = hash_session_token(rt);
            let cid = client_id.clone();
            let secret_opt = client_secret.clone();

            let result = st
                .db
                .with_conn(move |c| {
                    let Some(client) = load_oauth_client_conn(c, &cid)? else {
                        return Ok(Err((
                            StatusCode::UNAUTHORIZED,
                            "invalid_client",
                            "Unknown client_id",
                        )));
                    };
                    if !verify_client_secret(&client, secret_opt.as_deref(), is_basic) {
                        return Ok(Err((
                            StatusCode::UNAUTHORIZED,
                            "invalid_client",
                            "Client authentication failed",
                        )));
                    }
                    let row = c
                        .query_row(
                            "SELECT id, client_id, key_id, owner, scope, resource, code_hash, \
                                    refresh_expires_at, revoked_at \
                             FROM oauth_tokens WHERE refresh_token_hash = ?",
                            [&rt_hash],
                            |r| {
                                Ok((
                                    r.get::<_, String>(0)?,
                                    r.get::<_, String>(1)?,
                                    r.get::<_, String>(2)?,
                                    r.get::<_, String>(3)?,
                                    r.get::<_, String>(4)?,
                                    r.get::<_, String>(5)?,
                                    r.get::<_, Option<String>>(6)?,
                                    r.get::<_, i64>(7)?,
                                    r.get::<_, Option<i64>>(8)?,
                                ))
                            },
                        )
                        .optional()?;
                    let Some((
                        old_id,
                        stored_cid,
                        key_id,
                        owner,
                        scope,
                        resource,
                        code_hash,
                        refresh_exp,
                        revoked_at,
                    )) = row
                    else {
                        return Ok(Err((
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "Unknown refresh_token",
                        )));
                    };
                    let now = chrono::Utc::now().timestamp();
                    if refresh_exp <= now || stored_cid != cid {
                        return Ok(Err((StatusCode::BAD_REQUEST, "invalid_grant", "Invalid refresh token")));
                    }
                    if !grant::matches_resource(&resource, &requested_resource, &expected_origin) {
                        return Ok(Err((StatusCode::BAD_REQUEST, "invalid_target", "Resource differs from consent")));
                    }
                    if revoked_at.is_some() {
                        if let Some(hash) = &code_hash {
                            revoke_family(c, &key_id, &owner, &cid, hash, "oauth_refresh_replay")?;
                        }
                        return Ok(Err((StatusCode::BAD_REQUEST, "invalid_grant", "Refresh token revoked")));
                    }
                    if grant::verify_owner(c,&cid,&owner).is_err() {
                        return Ok(Err((StatusCode::BAD_REQUEST, "invalid_grant", "Invalid grant owner")));
                    }
                    let Ok((scope, expires)) = grant::lifetime(c, &key_id, &owner, &scope, &requested_scope) else {
                        return Ok(Err((StatusCode::BAD_REQUEST, "invalid_grant", "Invalid key or requested scope")));
                    };

                    // Rotate refresh token + issue fresh access token atomically
                    let new_id = Uuid::new_v4().to_string();
                    let new_access = random_prefixed("omo_");
                    let new_refresh = random_prefixed("omr_");
                    let new_access_hash = hash_session_token(&new_access);
                    let new_refresh_hash = hash_session_token(&new_refresh);
                    let new_refresh_exp = refresh_exp.min(expires);
                    let new_access_exp = (now + ACCESS_TOKEN_TTL_SECS).min(new_refresh_exp);

                    let tx = c.unchecked_transaction()?;
                    let marked = tx.execute(
                        "UPDATE oauth_tokens SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                        params![now, old_id],
                    )?;
                    if marked != 1 {
                        return Ok(Err((
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "Refresh token already rotated",
                        )));
                    }
                    tx.execute(
                        "INSERT INTO oauth_tokens(\
                            id, access_token_hash, refresh_token_hash, client_id, key_id, owner, \
                            scope, resource, code_hash, access_expires_at, refresh_expires_at, created_at\
                         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                        params![
                            new_id,
                            new_access_hash,
                            new_refresh_hash,
                            cid,
                            key_id,
                            owner,
                            scope,
                            resource,
                            code_hash,
                            new_access_exp,
                            new_refresh_exp,
                            now
                        ],
                    )?;
                    tx.execute(
                        "UPDATE oauth_clients SET last_used_at = ?1 WHERE client_id = ?2",
                        params![now, cid],
                    )?;
                    super::audit_with_details(&tx, &key_id, &owner, "oauth_refresh", None, "ok",
                        json!({"client_id":cid,"scope":scope,"resource":resource,"expires":new_access_exp}))?;
                    tx.commit()?;

                    Ok(Ok(json!({
                        "access_token": new_access,
                        "token_type": "Bearer",
                        "expires_in": new_access_exp - now,
                        "refresh_token": new_refresh,
                        "scope": scope,
                    })))
                })
                .await;

            match result {
                Ok(Ok(payload)) => {
                    let mut resp = (StatusCode::OK, Json(payload)).into_response();
                    resp.headers_mut()
                        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    resp.headers_mut()
                        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
                    with_mcp_cors(resp)
                }
                Ok(Err((st, code, desc))) => oauth_error(st, code, desc),
                Err(_) => oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Token refresh failed",
                ),
            }
        }
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Supported grant_types: authorization_code, refresh_token",
        ),
    }
}

fn revoke_family(
    c: &Connection,
    key: &str,
    owner: &str,
    client: &str,
    hash: &str,
    action: &str,
) -> AppResult<()> {
    let tx = c.unchecked_transaction()?;
    let n = tx.execute(
        "UPDATE oauth_tokens SET revoked_at=unixepoch()
        WHERE key_id=?1 AND owner=?2 AND client_id=?3 AND code_hash=?4 AND revoked_at IS NULL",
        params![key, owner, client, hash],
    )?;
    if n > 0 {
        super::audit_with_details(
            &tx,
            key,
            owner,
            action,
            None,
            "ok",
            json!({"client_id":client,"count":n}),
        )?;
    }
    tx.commit()?;
    Ok(())
}

async fn revoke_endpoint(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(form) = parse_form_or_json(&headers, &body) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Invalid request",
        );
    };
    let Some(token) = form.get("token").filter(|s| !s.is_empty()) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "Missing token");
    };
    let digest = hash_session_token(token);
    let basic = extract_basic_client_auth(&headers);
    let id = form
        .get("client_id")
        .cloned()
        .or_else(|| basic.as_ref().map(|(id, _)| id.clone()))
        .unwrap_or_default();
    if headers.get_all(header::AUTHORIZATION).iter().count() > 1
        || (headers.contains_key(header::AUTHORIZATION) && basic.is_none())
        || basic
            .as_ref()
            .is_some_and(|(cid, _)| cid != &id || form.contains_key("client_secret"))
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "Conflicting client credentials",
        );
    }
    let secret = form
        .get("client_secret")
        .cloned()
        .or_else(|| basic.as_ref().map(|(_, sec)| sec.clone()));
    let result = st.db.with_conn(move |c| {
        let Some(client) = load_oauth_client_conn(c, &id)? else { return Ok(false) };
        if !verify_client_secret(&client, secret.as_deref(), basic.is_some()) {
            return Ok(false);
        }
        let row: Option<(String,String,String)> = c.query_row(
            "SELECT key_id,owner,code_hash FROM oauth_tokens
             WHERE client_id=?1 AND code_hash IS NOT NULL AND (access_token_hash=?2 OR refresh_token_hash=?2)",
            params![id,digest], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))
        ).optional()?;
        if let Some((key,owner,hash)) = row {
            revoke_family(c,&key,&owner,&id,&hash,"oauth_revoke")?;
        }
        Ok(true)
    }).await;
    match result {
        Ok(true) => with_mcp_cors(StatusCode::OK.into_response()),
        Ok(false) => oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Client authentication failed",
        ),
        Err(_) => oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Revocation failed",
        ),
    }
}

// ---------------------------------------------------------------------------
// OAuth Access Token Authentication (`omo_*`) -> Live Access Center `Key`
// ---------------------------------------------------------------------------

pub(super) async fn authenticate_oauth_token(
    st: &AppState,
    raw_token: &str,
    headers: &HeaderMap,
    path: &str,
) -> AppResult<Key> {
    if !matches!(path, "/mcp" | "/api/v1/client/mcp") {
        return Err(unauthorized());
    }
    let resource = format!("{}{path}", resolve_origin(headers));
    let digest = hash_session_token(raw_token);
    let key = st.db.with_conn(move |c| {
            let (token_id, client_id, key_id, serial): (String,String,String,i64) = c
                .query_row(
                    "SELECT t.id, t.client_id, t.key_id, -s.serial FROM oauth_tokens t
                     JOIN oauth_token_serials s ON s.token_id=t.id
                     WHERE t.access_token_hash=?1 AND t.resource=?2",
                    params![digest, resource],
                    |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)),
                )
                .optional()?
                .ok_or_else(unauthorized)?;
            let mut k = active(c, &key_id)?;
            recheck(c, &mut k, serial)?;
            let now = chrono::Utc::now().timestamp();
            let _ = c.prepare_cached(
                "UPDATE oauth_tokens SET last_used_at = ?1 WHERE id = ?2 AND (last_used_at IS NULL OR last_used_at < ?1 - 60)",
            )?.execute(params![now, token_id]);
            let _ = c.prepare_cached(
                "UPDATE oauth_clients SET last_used_at = ?1 WHERE client_id = ?2 AND (last_used_at IS NULL OR last_used_at < ?1 - 60)",
            )?.execute(params![now, client_id]);
            let _ = c.prepare_cached(
                "UPDATE client_keys SET last_used = ?1 WHERE id = ?2 AND (last_used IS NULL OR last_used < ?1 - 60)",
            )?.execute(params![now, key_id]);
            Ok(k)
        })
        .await?;

    st.client_traffic.allow(format!("key:{}", key.id), 120)?;
    st.client_traffic
        .allow(format!("issuer:{}", key.owner), 720)?;
    Ok(key)
}

// ---------------------------------------------------------------------------
// Admin OAuth Overview & Management Endpoints (Access Center)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub(super) struct KeyOAuthSummary {
    pub client_id: String,
    pub client_name: String,
    pub brand: &'static str,
    pub active_sessions: i64,
    pub last_used_at: Option<i64>,
}

pub(super) fn load_oauth_summary_conn(
    c: &Connection,
    owner: &str,
) -> AppResult<(Value, HashMap<String, KeyOAuthSummary>)> {
    let now = chrono::Utc::now().timestamp();
    let mut clients_out = Vec::new();
    let mut stmt = c.prepare(
        "SELECT c.client_id, c.client_name, c.redirect_uris_json, c.token_endpoint_auth_method, \
                c.registration_source, c.client_uri, c.scope, c.created_at, c.last_used_at, \
                (SELECT count(*) FROM oauth_tokens t WHERE t.client_id=c.client_id AND t.revoked_at IS NULL AND t.refresh_expires_at > ?1 AND t.owner=?2), \
                (SELECT count(DISTINCT t.key_id) FROM oauth_tokens t WHERE t.client_id=c.client_id AND t.revoked_at IS NULL AND t.refresh_expires_at > ?1 AND t.owner=?2) \
         FROM oauth_clients c WHERE (c.registration_source!='manual' AND c.created_by IS NULL) \
             OR c.created_by=(SELECT 'principal:'||id FROM iam_users WHERE username=?2) \
         ORDER BY c.last_used_at DESC NULLS LAST, c.created_at DESC LIMIT 100",
    )?;
    let mut total_active_tokens: i64 = 0;
    for row in stmt.query_map(params![now, owner], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, i64>(7)?,
            r.get::<_, Option<i64>>(8)?,
            r.get::<_, i64>(9)?,
            r.get::<_, i64>(10)?,
        ))
    })? {
        let (
            cid,
            cname,
            uris_json,
            auth_method,
            src,
            curi,
            scope,
            created_at,
            last_used_at,
            active_tokens,
            linked_keys,
        ) = row?;
        total_active_tokens += active_tokens;
        let uris: Vec<String> = serde_json::from_str(&uris_json).unwrap_or_default();
        let brand = detect_client_brand(&cname, uris.first().map(String::as_str).unwrap_or(""));
        clients_out.push(json!({
            "client_id": cid,
            "client_name": cname,
            "brand": brand,
            "redirect_uris": uris,
            "token_endpoint_auth_method": auth_method,
            "registration_source": src,
            "client_uri": curi,
            "scope": scope,
            "created_at": created_at,
            "last_used_at": last_used_at,
            "active_sessions": active_tokens,
            "linked_keys": linked_keys,
        }));
    }

    // Per-key latest OAuth binding summary
    let mut key_map: HashMap<String, KeyOAuthSummary> = HashMap::new();
    let mut k_stmt = c.prepare(
        "SELECT t.key_id, t.client_id, c.client_name, c.redirect_uris_json, \
                count(*) AS cnt, max(COALESCE(t.last_used_at, t.created_at)) AS latest \
         FROM oauth_tokens t JOIN oauth_clients c ON c.client_id=t.client_id \
         WHERE t.owner=?1 AND t.revoked_at IS NULL AND t.refresh_expires_at > ?2 \
         GROUP BY t.key_id, t.client_id \
         ORDER BY latest DESC",
    )?;
    for row in k_stmt.query_map(params![owner, now], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, Option<i64>>(5)?,
        ))
    })? {
        let (kid, cid, cname, uris_json, cnt, latest) = row?;
        let uris: Vec<String> = serde_json::from_str(&uris_json).unwrap_or_default();
        let brand = detect_client_brand(&cname, uris.first().map(String::as_str).unwrap_or(""));
        key_map.entry(kid).or_insert(KeyOAuthSummary {
            client_id: cid,
            client_name: cname,
            brand,
            active_sessions: cnt,
            last_used_at: latest,
        });
    }

    let base = origin();
    let oauth_block = json!({
        "issuer": base,
        "public_url_configured": base.starts_with("https://") || base.starts_with("http://"),
        "public_url_is_https": base.starts_with("https://"),
        "mcp_path": "/mcp",
        "legacy_mcp_path": "/api/v1/client/mcp",
        "authorization_path": "/oauth/authorize",
        "token_path": "/oauth/token",
        "registration_path": "/oauth/register",
        "revocation_path": "/oauth/revoke",
        "protected_resource_metadata_path": "/.well-known/oauth-protected-resource/mcp",
        "authorization_server_metadata_path": "/.well-known/oauth-authorization-server",
        "active_sessions_count": total_active_tokens,
        "clients": clients_out,
    });

    Ok((oauth_block, key_map))
}

async fn list_oauth_clients(
    State(st): State<AppState>,
    auth: UnlockedAuth,
) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username;
    let (oauth_block, _) = st
        .db
        .with_conn(move |c| load_oauth_summary_conn(c, &owner))
        .await?;
    Ok(Json(oauth_block))
}

#[derive(Debug, Deserialize)]
struct CreateManualClientRequest {
    client_name: String,
    redirect_uris: Vec<String>,
    #[serde(default = "default_auth_method")]
    token_endpoint_auth_method: String,
}

fn default_auth_method() -> String {
    "client_secret_post".into()
}

async fn create_manual_oauth_client(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<CreateManualClientRequest>,
) -> AppResult<Json<Value>> {
    let name: String = req
        .client_name
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(96)
        .collect();
    if name.is_empty() {
        return Err(bad("Client name is required"));
    }
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 16 {
        return Err(bad("Provide 1 to 16 redirect URIs"));
    }
    let mut clean_uris = Vec::new();
    let mut seen = HashSet::new();
    for u in &req.redirect_uris {
        let valid = validate_redirect_uri(u).map_err(bad)?;
        if seen.insert(valid.clone()) {
            clean_uris.push(valid);
        }
    }
    let auth_method = req.token_endpoint_auth_method.trim().to_string();
    if !matches!(
        auth_method.as_str(),
        "none" | "client_secret_post" | "client_secret_basic"
    ) {
        return Err(bad(
            "token_endpoint_auth_method must be none, client_secret_post, or client_secret_basic",
        ));
    }

    let client_id = random_prefixed("omc_");
    let raw_secret = if auth_method == "none" {
        None
    } else {
        Some(random_prefixed("oms_"))
    };
    let secret_hash = raw_secret.as_deref().map(hash_session_token);
    let now = chrono::Utc::now().timestamp();
    let actor = auth.session.identity.username.clone();

    let cid = client_id.clone();
    let cname = name.clone();
    let uris_json = serde_json::to_string(&clean_uris)?;
    let am = auth_method.clone();
    st.db
        .with_conn(move |c| {
            let tx=c.unchecked_transaction()?;
            crate::api::control::verify_session(&tx,&auth)?;
            let owner:String=tx.query_row(
                "SELECT 'principal:'||id FROM iam_users WHERE username=?", [&actor], |r|r.get(0))?;
            tx.execute(
                "INSERT INTO oauth_clients(\
                    client_id, client_name, client_secret_hash, redirect_uris_json, \
                    grant_types_json, response_types_json, token_endpoint_auth_method, \
                    registration_source, client_uri, logo_uri, scope, created_by, created_at\
                 ) VALUES(?1,?2,?3,?4,'[\"authorization_code\",\"refresh_token\"]','[\"code\"]',?5,'manual','','','mcp:tools',?6,?7)",
                params![cid, cname, secret_hash, uris_json, am, owner, now],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await?;

    Ok(Json(json!({
        "client_id": client_id,
        "client_secret": raw_secret,
        "client_name": name,
        "redirect_uris": clean_uris,
        "token_endpoint_auth_method": auth_method,
        "registration_source": "manual",
        "created_at": now,
    })))
}

async fn delete_oauth_client(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let actor = auth.session.identity.username.clone();
    let deleted = st
        .db
        .with_conn(move |c| {
            let tx=c.unchecked_transaction()?;
            crate::api::control::verify_session(&tx,&auth)?;
            let n = tx.execute("DELETE FROM oauth_clients WHERE client_id=? AND registration_source='manual'
                AND created_by=(SELECT 'principal:'||id FROM iam_users WHERE username=?)", params![id, actor])?;
            if n > 0 {
                tx.execute(
                    "INSERT INTO audit_logs(timestamp,category,host_id,action,summary,status,details_json) \
                     VALUES(?,'client_api',NULL,'oauth_client_delete',?,'ok',?)",
                    params![
                        chrono::Utc::now().to_rfc3339(),
                        format!("{actor} · Deleted OAuth client {id}"),
                        json!({"client_id": id}).to_string()
                    ],
                )?;
            }
            tx.commit()?;
            Ok(n)
        })
        .await?;
    if deleted == 0 {
        return Err(AppError::NotFound("OAuth client not found".into()));
    }
    Ok(Json(json!({ "ok": true })))
}

async fn revoke_client_tokens(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let actor = auth.session.identity.username.clone();
    let now = chrono::Utc::now().timestamp();
    let count = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            crate::api::control::verify_session(&tx,&auth)?;
            let n = tx.execute(
                "UPDATE oauth_tokens SET revoked_at=?1 WHERE client_id=?2 AND owner=?3 AND revoked_at IS NULL",
                params![now, id, actor],
            )?;
            let pending = tx.execute(
                "UPDATE oauth_auth_codes SET used_at=?1 WHERE client_id=?2 AND created_by=?3 AND used_at IS NULL",
                params![now, id, actor],
            )?;
            tx.execute("INSERT INTO audit_logs(timestamp,category,action,summary,status,details_json)
                        VALUES(?1,'client_api','oauth_admin_revoke',?2,'ok',?3)",
                params![chrono::Utc::now().to_rfc3339(), format!("{actor} · OAuth revoke"),
                    json!({"client_id":id,"count":n,"pending":pending}).to_string()])?;
            tx.commit()?;
            Ok(n)
        })
        .await?;
    Ok(Json(json!({ "ok": true, "revoked_count": count })))
}

async fn revoke_key_tokens(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let actor = auth.session.identity.username.clone();
    let now = chrono::Utc::now().timestamp();
    let count = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            crate::api::control::verify_session(&tx,&auth)?;
            let n = tx.execute(
                "UPDATE oauth_tokens SET revoked_at=?1 WHERE key_id=?2 AND owner=?3 AND revoked_at IS NULL",
                params![now, id, actor],
            )?;
            let pending = tx.execute(
                "UPDATE oauth_auth_codes SET used_at=?1 WHERE key_id=?2 AND created_by=?3 AND used_at IS NULL",
                params![now, id, actor],
            )?;
            tx.execute("INSERT INTO audit_logs(timestamp,category,action,summary,status,details_json)
                        VALUES(?1,'client_api','oauth_admin_revoke',?2,'ok',?3)",
                params![chrono::Utc::now().to_rfc3339(), format!("{actor} · OAuth revoke"),
                    json!({"key_id":id,"count":n,"pending":pending}).to_string()])?;
            tx.commit()?;
            Ok(n)
        })
        .await?;
    Ok(Json(json!({ "ok": true, "revoked_count": count })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_router, config::Config, db::Database};
    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use tempfile::tempdir;
    use tower::ServiceExt;

    async fn read_json(resp: Response) -> Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    async fn setup_test_app() -> (tempfile::TempDir, AppState, Router, String) {
        let dir = tempdir().unwrap();
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.path().to_path_buf();
        let db = Database::open(&cfg.db_path()).unwrap();
        let state = AppState::new(cfg, db);
        let router = build_router(state.clone());

        // Setup initial admin & unlock vault
        let setup = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/setup")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"username":"owner","password":"CorrectHorseBatteryStaple!99"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(setup.status(), StatusCode::OK);
        let cookie = setup
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|s| s.starts_with("aegis_session="))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // Create one host so MCP tools_list & hosts_list have real data
        let host_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/hosts")
                    .header("cookie", &cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "edge-node-1",
                            "hostname": "10.20.30.40",
                            "port": 22,
                            "username": "ops",
                            "auth_type": "password",
                            "password": "dummy-password-123"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(host_resp.status(), StatusCode::CREATED);

        (dir, state, router, cookie)
    }

    mod grants;

    #[tokio::test]
    async fn standard_mcp_oauth21_discovery_dcr_pkce_refresh_and_revocation() {
        let (_dir, state, router, cookie) = setup_test_app().await;

        // 1. Unauthenticated GET & POST /mcp return 401 with RFC 9728 WWW-Authenticate
        for method in ["GET", "POST"] {
            let req = Request::builder()
                .method(method)
                .uri("/mcp")
                .header("host", "ops.example.test")
                .header("x-forwarded-proto", "https")
                .body(if method == "POST" {
                    Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"chatgpt","version":"1"}}}"#)
                } else {
                    Body::empty()
                })
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            let www = resp
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(www.contains("resource_metadata=\""));
            assert!(www.contains("/.well-known/oauth-protected-resource/mcp\""));
            assert_eq!(
                resp.headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .unwrap()
                    .to_str()
                    .unwrap(),
                "*"
            );
        }

        // 2. RFC 9728 & RFC 8414 & OpenID discovery documents
        let prm = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-protected-resource/mcp")
                    .header("host", "ops.example.test")
                    .header("x-forwarded-proto", "https")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prm.status(), StatusCode::OK);
        let prm_json = read_json(prm).await;
        assert_eq!(prm_json["resource"], "https://ops.example.test/mcp");
        assert_eq!(
            prm_json["authorization_servers"][0],
            "https://ops.example.test"
        );

        let asm = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-authorization-server")
                    .header("host", "ops.example.test")
                    .header("x-forwarded-proto", "https")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(asm.status(), StatusCode::OK);
        let asm_json = read_json(asm).await;
        assert_eq!(
            asm_json["authorization_endpoint"],
            "https://ops.example.test/oauth/authorize"
        );
        assert_eq!(
            asm_json["token_endpoint"],
            "https://ops.example.test/oauth/token"
        );
        assert_eq!(
            asm_json["registration_endpoint"],
            "https://ops.example.test/oauth/register"
        );
        assert_eq!(asm_json["code_challenge_methods_supported"][0], "S256");
        assert_eq!(asm_json["client_id_metadata_document_supported"], true);

        // 3. RFC 7591 Dynamic Client Registration (ChatGPT HTTPS + Antigravity custom scheme)
        let bad_dcr = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "client_name": "Evil",
                            "redirect_uris": ["javascript:alert(1)"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_dcr.status(), StatusCode::BAD_REQUEST);

        let dcr = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "client_name": "Antigravity IDE",
                            "redirect_uris": [
                                "antigravity://oauth/callback",
                                "https://chatgpt.com/connector_platform_oauth_redirect"
                            ],
                            "token_endpoint_auth_method": "none"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dcr.status(), StatusCode::CREATED);
        let dcr_json = read_json(dcr).await;
        let client_id = dcr_json["client_id"].as_str().unwrap().to_string();
        assert!(client_id.starts_with("omc_"));

        // 4. Inspect authorization request & obtain host_id
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-1234567890abcdef";
        let challenge = pkce_s256(verifier);

        let inspect = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/oauth/authorize/inspect")
                    .header("host", "ops.example.test")
                    .header("x-forwarded-proto", "https")
                    .header("cookie", &cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "client_id": client_id,
                            "redirect_uri": "antigravity://oauth/callback",
                            "response_type": "code",
                            "state": "xyz-987",
                            "scope": "mcp:tools monitor",
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "resource": "https://ops.example.test/mcp"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(inspect.status(), StatusCode::OK);
        let inspect_json = read_json(inspect).await;
        assert_eq!(inspect_json["client"]["brand"], "antigravity");
        let host_id = inspect_json["overview"]["hosts"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();

        // 4b. Deny decision returns access_denied redirect
        let deny = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/oauth/authorize/decision")
                    .header("host", "ops.example.test")
                    .header("x-forwarded-proto", "https")
                    .header("cookie", &cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "approved": false,
                            "client_id": client_id,
                            "redirect_uri": "antigravity://oauth/callback",
                            "response_type": "code",
                            "state": "xyz-987",
                            "code_challenge": challenge,
                            "code_challenge_method": "S256"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deny.status(), StatusCode::OK);
        let deny_json = read_json(deny).await;
        assert!(
            deny_json["redirect_to"]
                .as_str()
                .unwrap()
                .contains("error=access_denied")
        );

        // 5. Approve authorization — atomically creates Access Key & issues code
        let approve = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/oauth/authorize/decision")
                    .header("host", "ops.example.test")
                    .header("x-forwarded-proto", "https")
                    .header("cookie", &cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "approved": true,
                            "client_id": client_id,
                            "redirect_uri": "antigravity://oauth/callback",
                            "response_type": "code",
                            "state": "xyz-987",
                            "scope": "mcp:tools monitor",
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "resource": "https://ops.example.test/mcp",
                            "new_key": {
                                "name": "Antigravity IDE · MCP",
                                "workspace_id": "personal",
                                "days": 90,
                                "run_mode": "manual",
                                "host_ids": [host_id],
                                "host_preset": "readonly"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(approve.status(), StatusCode::OK);
        let approve_json = read_json(approve).await;
        let key_id = approve_json["key_id"].as_str().unwrap().to_string();
        let redirect_url = Url::parse(approve_json["redirect_to"].as_str().unwrap()).unwrap();
        let mut code = String::new();
        let mut state_back = String::new();
        for (k, v) in redirect_url.query_pairs() {
            if k == "code" {
                code = v.into_owned();
            } else if k == "state" {
                state_back = v.into_owned();
            }
        }
        assert!(code.starts_with("oma_"));
        assert_eq!(state_back, "xyz-987");

        // 6. Token exchange rejects wrong PKCE verifier
        let wrong_pkce = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&client_id={client_id}&code={code}&redirect_uri=antigravity%3A%2F%2Foauth%2Fcallback&code_verifier=wrong-verifier-00000000000000000000000000000000000000"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_pkce.status(), StatusCode::BAD_REQUEST);

        // 7. Token exchange succeeds with valid PKCE verifier
        let tok_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header("host", "ops.example.test")
                    .header("x-forwarded-proto", "https")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&client_id={client_id}&code={code}&redirect_uri=antigravity%3A%2F%2Foauth%2Fcallback&code_verifier={verifier}&resource=https%3A%2F%2Fops.example.test%2Fmcp"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_resp.status(), StatusCode::OK);
        let tok_json = read_json(tok_resp).await;
        let access_token = tok_json["access_token"].as_str().unwrap().to_string();
        let refresh_token = tok_json["refresh_token"].as_str().unwrap().to_string();
        assert!(access_token.starts_with("omo_"));
        assert!(refresh_token.starts_with("omr_"));

        // 8. Standard MCP initialize, tools/list, resources/list, prompts/list, tools/call on `/mcp`
        let init_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "ops.example.test")
                    .header("origin", "https://chatgpt.com")
                    .header("authorization", format!("Bearer {access_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2025-11-25",
                                "capabilities": {},
                                "clientInfo": {"name": "Antigravity", "version": "1.0"}
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(init_resp.status(), StatusCode::OK);
        assert!(init_resp.headers().get("mcp-session-id").is_some());
        assert!(init_resp.headers().get("x-request-id").is_some());
        let init_json = read_json(init_resp).await;
        assert_eq!(init_json["result"]["serverInfo"]["name"], "opslink");

        let list_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "ops.example.test")
                    .header("authorization", format!("Bearer {access_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json = read_json(list_resp).await;
        let tool_names: Vec<&str> = list_json["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(tool_names.contains(&"hosts_list"));
        assert!(!tool_names.contains(&"server_exec")); // readonly preset enforced!

        let call_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "ops.example.test")
                    .header("authorization", format!("Bearer {access_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "hosts_list", "arguments": {}}
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(call_resp.status(), StatusCode::OK);
        let call_json = read_json(call_resp).await;
        assert_eq!(call_json["result"]["isError"], false);
        assert_eq!(
            call_json["result"]["structuredContent"]["hosts"][0]["name"],
            "edge-node-1"
        );

        // 9. Lock vault -> refresh_token rotation STILL works seamlessly!
        state.vault.lock().await;
        assert!(!state.vault.is_unlocked().await);

        let ref_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header("host", "ops.example.test")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=refresh_token&client_id={client_id}&refresh_token={refresh_token}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ref_resp.status(), StatusCode::OK);
        let ref_json = read_json(ref_resp).await;
        let new_access = ref_json["access_token"].as_str().unwrap().to_string();
        assert_ne!(new_access, access_token);

        // Old rotated token is now rejected with 401 + WWW-Authenticate
        let old_check = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "ops.example.test")
                    .header("authorization", format!("Bearer {access_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"jsonrpc":"2.0","id":4,"method":"ping","params":{}}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(old_check.status(), StatusCode::UNAUTHORIZED);

        // New rotated token works immediately
        let new_check = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "ops.example.test")
                    .header("authorization", format!("Bearer {new_access}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"jsonrpc":"2.0","id":5,"method":"ping","params":{}}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(new_check.status(), StatusCode::OK);

        // 10. Revoking backing Access Key immediately kills OAuth token via DB trigger
        state
            .db
            .with_conn(move |c| {
                c.execute(
                    "UPDATE client_keys SET revoked = unixepoch() WHERE id = ?",
                    [key_id],
                )?;
                Ok(())
            })
            .await
            .unwrap();

        let revoked_check = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "ops.example.test")
                    .header("authorization", format!("Bearer {new_access}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"jsonrpc":"2.0","id":6,"method":"ping","params":{}}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoked_check.status(), StatusCode::UNAUTHORIZED);
    }
}
