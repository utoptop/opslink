//! Panel-wide outbound HTTP/HTTPS/SOCKS5/Shadowsocks proxy subsystem (OpsLink 3.4.0).
//!
//! - Works before web login, after vault auto-lock, and across cold restarts by encrypting stored
//!   proxy URLs with a local 32-byte key (`<data_dir>/.panel_proxy.key`, mode 0600) instead of the
//!   interactive Web Vault key.
//! - Supports `direct`, `custom` (panel UI), and `env` (`opslink.toml [proxy]` or standard
//!   `ALL_PROXY` / `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY`) modes.
//! - Applies uniformly to GitHub API, Projects/Repo sync, Cloud providers, SSO/Turnstile/CF Access,
//!   Ops notifications/webhooks, External MCP servers, and as default fallback for AI Global proxy.

use std::path::{Path, PathBuf};
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, Instant};

use axum::{Json, extract::State};
use chrono::Utc;
use rand::Rng;
use reqwest::{ClientBuilder, NoProxy, Proxy};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::ai::proxy::{
    DEFAULT_PROXY_PROBE_URL, is_ss_uri, mask_proxy_url, transport_error, validate_proxy_url,
};
use crate::ai::shadowsocks::parse_ss_uri;
use crate::config;
use crate::error::{AppError, AppResult};
use crate::security::auth::UnlockedAuth;
use crate::security::vault::{decrypt_with_key, encrypt_with_key};
use crate::state::AppState;

const PANEL_PROXY_AAD: &[u8] = b"panel_proxy:v1:url";
const DEFAULT_NO_PROXY: &str = "localhost,127.0.0.1,::1";
const KEY_FILE_NAME: &str = ".panel_proxy.key";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PanelProxyMode {
    Direct,
    Custom,
    Env,
}

impl PanelProxyMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Custom => "custom",
            Self::Env => "env",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "direct" | "none" | "off" => Some(Self::Direct),
            "custom" | "manual" | "panel" => Some(Self::Custom),
            "env" | "system" | "auto" => Some(Self::Env),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyScope {
    Github,
    Cloud,
    SsoAuth,
    Notifications,
    AiFallback,
    McpExternal,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PanelProxyScopes {
    pub github: bool,
    pub cloud: bool,
    pub sso_auth: bool,
    pub notifications: bool,
    pub ai_fallback: bool,
    pub mcp_external: bool,
}

impl Default for PanelProxyScopes {
    fn default() -> Self {
        Self {
            github: true,
            cloud: true,
            sso_auth: true,
            notifications: true,
            ai_fallback: true,
            mcp_external: true,
        }
    }
}

impl PanelProxyScopes {
    pub fn allows(&self, scope: ProxyScope) -> bool {
        match scope {
            ProxyScope::Github => self.github,
            ProxyScope::Cloud => self.cloud,
            ProxyScope::SsoAuth => self.sso_auth,
            ProxyScope::Notifications => self.notifications,
            ProxyScope::AiFallback => self.ai_fallback,
            ProxyScope::McpExternal => self.mcp_external,
        }
    }
}

#[derive(Clone)]
struct RuntimeSnapshot {
    #[allow(dead_code)]
    mode: PanelProxyMode,
    effective_url: Option<Zeroizing<String>>,
    /// If `effective_url` is an `ss://` URI, this holds the live local `socks5h://127.0.0.1:<port>`
    /// relay managed by `AppState.ss_tunnels` so even sync/stateless builders can use it.
    ss_relay_url: Option<String>,
    no_proxy: String,
    apply_to: PanelProxyScopes,
    #[allow(dead_code)]
    config_source: String,
}

impl Default for RuntimeSnapshot {
    fn default() -> Self {
        Self::from_env_only()
    }
}

impl RuntimeSnapshot {
    fn from_env_only() -> Self {
        let mode = config::value("OPSLINK_PROXY_MODE")
            .ok()
            .and_then(|v| PanelProxyMode::parse(&v))
            .unwrap_or(PanelProxyMode::Env);
        let (env_url, source) = detect_env_proxy();
        let no_proxy = normalize_no_proxy(&detect_env_no_proxy());
        let effective_url = match mode {
            PanelProxyMode::Direct => None,
            PanelProxyMode::Env | PanelProxyMode::Custom => env_url.map(Zeroizing::new),
        };
        let config_source = match (&mode, &effective_url) {
            (PanelProxyMode::Direct, _) => "config_direct".to_string(),
            (_, Some(_)) => source,
            (_, None) => "direct".to_string(),
        };
        Self {
            mode,
            effective_url,
            ss_relay_url: None,
            no_proxy,
            apply_to: PanelProxyScopes::default(),
            config_source,
        }
    }
}

static RUNTIME: LazyLock<RwLock<RuntimeSnapshot>> =
    LazyLock::new(|| RwLock::new(RuntimeSnapshot::from_env_only()));

fn detect_env_proxy() -> (Option<String>, String) {
    if let Ok(v) = config::value("OPSLINK_PROXY_URL") {
        let t = v.trim();
        if !t.is_empty() && validate_proxy_url(t).is_ok() {
            return (
                Some(t.to_string()),
                if config::file_loaded() {
                    "opslink.toml".to_string()
                } else {
                    "env:OPSLINK_PROXY_URL".to_string()
                },
            );
        }
    }
    for key in [
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ] {
        if let Ok(v) = std::env::var(key) {
            let t = v.trim();
            if !t.is_empty() && validate_proxy_url(t).is_ok() {
                return (Some(t.to_string()), format!("env:{key}"));
            }
        }
    }
    (None, "direct".to_string())
}

fn detect_env_no_proxy() -> String {
    if let Ok(v) = config::value("OPSLINK_NO_PROXY")
        && !v.trim().is_empty()
    {
        return v;
    }
    for key in ["NO_PROXY", "no_proxy"] {
        if let Ok(v) = std::env::var(key)
            && !v.trim().is_empty()
        {
            return v;
        }
    }
    DEFAULT_NO_PROXY.to_string()
}

pub fn normalize_no_proxy(raw: &str) -> String {
    let mut entries: Vec<String> = Vec::new();
    for part in raw.split([',', '\n', '\r', ';', ' ']) {
        let t = part.trim();
        if t.is_empty() || t.len() > 255 || t.chars().any(char::is_control) {
            continue;
        }
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(t)) {
            entries.push(t.to_string());
        }
    }
    for required in ["localhost", "127.0.0.1", "::1"] {
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(required)) {
            entries.push(required.to_string());
        }
    }
    entries.join(",")
}

/// Checks whether `target_url` matches the `no_proxy` bypass list.
pub fn is_bypassed_by_no_proxy(target_url: &str, no_proxy: &str) -> bool {
    let Ok(url) = Url::parse(target_url) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let host_clean = host.trim_matches(['[', ']']).to_ascii_lowercase();
    for rule in no_proxy.split([',', '\n', '\r', ';', ' ']) {
        let r = rule.trim().to_ascii_lowercase();
        if r.is_empty() {
            continue;
        }
        if r == "*" {
            return true;
        }
        // Strip optional :port from rule
        let r_host = if r.starts_with('[') {
            r.trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or("")
        } else if r.matches(':').count() == 1 {
            r.split(':').next().unwrap_or("")
        } else {
            r.as_str()
        };
        if r_host.is_empty() {
            continue;
        }
        if let Some(suffix) = r_host.strip_prefix('.') {
            if host_clean == suffix || host_clean.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if host_clean == r_host || host_clean.ends_with(&format!(".{r_host}")) {
            return true;
        }
    }
    false
}

fn load_or_create_local_key(data_dir: &Path) -> AppResult<Zeroizing<[u8; 32]>> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| AppError::Internal(format!("Failed to prepare proxy key dir: {e}")))?;
    let key_path: PathBuf = data_dir.join(KEY_FILE_NAME);
    if key_path.exists() {
        let raw = std::fs::read(&key_path)
            .map_err(|e| AppError::Internal(format!("Failed to read panel proxy key: {e}")))?;
        let trimmed = String::from_utf8_lossy(&raw).trim().to_string();
        if let Ok(bytes) = hex::decode(&trimmed)
            && bytes.len() == 32
        {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            return Ok(Zeroizing::new(arr));
        }
        if raw.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw);
            return Ok(Zeroizing::new(arr));
        }
        return Err(AppError::Internal(
            "Corrupt panel proxy key file; remove .panel_proxy.key and re-save proxy settings"
                .into(),
        ));
    }

    let mut key = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut *key);
    let encoded = Zeroizing::new(hex::encode(*key));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&key_path)
            .map_err(|e| AppError::Internal(format!("Failed to create panel proxy key: {e}")))?;
        f.write_all(encoded.as_bytes())
            .map_err(|e| AppError::Internal(format!("Failed to write panel proxy key: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&key_path, encoded.as_bytes())
            .map_err(|e| AppError::Internal(format!("Failed to write panel proxy key: {e}")))?;
    }
    Ok(key)
}

#[derive(Debug, Clone)]
struct StoredRow {
    mode: PanelProxyMode,
    proxy_url_cipher: Option<String>,
    no_proxy: String,
    apply_to: PanelProxyScopes,
    updated_at: Option<String>,
}

async fn read_db_row(state: &AppState) -> AppResult<Option<StoredRow>> {
    state
        .db
        .with_conn(|c| {
            let row = c
                .query_row(
                    "SELECT mode, proxy_url_cipher, no_proxy, apply_to_json, updated_at \
                     FROM panel_proxy_settings WHERE id = 1",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Option<String>>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                        ))
                    },
                )
                .optional()?;
            Ok(row.map(|(mode, cipher, no_proxy, apply_to_json, updated_at)| StoredRow {
                mode: PanelProxyMode::parse(&mode).unwrap_or(PanelProxyMode::Env),
                proxy_url_cipher: cipher,
                no_proxy,
                apply_to: serde_json::from_str(&apply_to_json).unwrap_or_default(),
                updated_at: Some(updated_at),
            }))
        })
        .await
}

fn decrypt_stored_url(data_dir: &Path, cipher: &str) -> AppResult<Zeroizing<String>> {
    let key = load_or_create_local_key(data_dir)?;
    decrypt_with_key(&key, PANEL_PROXY_AAD, cipher)
}

fn encrypt_stored_url(data_dir: &Path, plain: &str) -> AppResult<String> {
    let key = load_or_create_local_key(data_dir)?;
    encrypt_with_key(&key, PANEL_PROXY_AAD, plain)
}

async fn refresh_runtime_from_row(state: &AppState, row: Option<&StoredRow>) -> AppResult<()> {
    let (env_url, env_source) = detect_env_proxy();
    let snapshot = match row {
        Some(r) => match r.mode {
            PanelProxyMode::Direct => RuntimeSnapshot {
                mode: PanelProxyMode::Direct,
                effective_url: None,
                ss_relay_url: None,
                no_proxy: normalize_no_proxy(&r.no_proxy),
                apply_to: r.apply_to.clone(),
                config_source: "panel_direct".to_string(),
            },
            PanelProxyMode::Custom => {
                let plain = match r.proxy_url_cipher.as_deref() {
                    Some(c) => match decrypt_stored_url(&state.config.data_dir, c) {
                        Ok(u) if !u.trim().is_empty() => Some(u),
                        Ok(_) => None,
                        Err(e) => {
                            tracing::warn!(error = %e, "Failed to decrypt panel proxy URL; falling back to direct");
                            None
                        }
                    },
                    None => None,
                };
                let ss_relay_url = if let Some(ref u) = plain
                    && is_ss_uri(u.as_str())
                {
                    match parse_ss_uri(u.as_str()) {
                        Ok(cfg) => match state.ss_tunnels.get_or_spawn_cached(cfg).await {
                            Ok((local, _)) => Some(local),
                            Err(e) => {
                                tracing::warn!(error = %e, "Failed to start panel Shadowsocks relay");
                                None
                            }
                        },
                        Err(_) => None,
                    }
                } else {
                    None
                };
                RuntimeSnapshot {
                    mode: PanelProxyMode::Custom,
                    config_source: if plain.is_some() {
                        "panel".to_string()
                    } else {
                        "direct".to_string()
                    },
                    effective_url: plain,
                    ss_relay_url,
                    no_proxy: normalize_no_proxy(&r.no_proxy),
                    apply_to: r.apply_to.clone(),
                }
            }
            PanelProxyMode::Env => {
                let effective = env_url.map(Zeroizing::new);
                let ss_relay_url = if let Some(ref u) = effective
                    && is_ss_uri(u.as_str())
                {
                    parse_ss_uri(u.as_str())
                        .ok()
                        .and_then(|_| None) // spawned lazily via async helper if needed
                } else {
                    None
                };
                let ss_relay_url = if ss_relay_url.is_none()
                    && let Some(ref u) = effective
                    && is_ss_uri(u.as_str())
                    && let Ok(cfg) = parse_ss_uri(u.as_str())
                {
                    state
                        .ss_tunnels
                        .get_or_spawn_cached(cfg)
                        .await
                        .ok()
                        .map(|(local, _)| local)
                } else {
                    ss_relay_url
                };
                let no_proxy = if r.no_proxy.trim().is_empty() {
                    normalize_no_proxy(&detect_env_no_proxy())
                } else {
                    normalize_no_proxy(&r.no_proxy)
                };
                RuntimeSnapshot {
                    mode: PanelProxyMode::Env,
                    config_source: if effective.is_some() {
                        env_source
                    } else {
                        "direct".to_string()
                    },
                    effective_url: effective,
                    ss_relay_url,
                    no_proxy,
                    apply_to: r.apply_to.clone(),
                }
            }
        },
        None => {
            let mut snap = RuntimeSnapshot::from_env_only();
            if let Some(ref u) = snap.effective_url
                && is_ss_uri(u.as_str())
                && let Ok(cfg) = parse_ss_uri(u.as_str())
                && let Ok((local, _)) = state.ss_tunnels.get_or_spawn_cached(cfg).await
            {
                snap.ss_relay_url = Some(local);
            }
            snap
        }
    };

    if let Ok(mut guard) = RUNTIME.write() {
        *guard = snapshot;
    }
    Ok(())
}

/// Loads persisted panel proxy settings on server startup into the in-memory runtime.
pub async fn load_from_db(state: &AppState) -> AppResult<()> {
    let row = read_db_row(state).await?;
    refresh_runtime_from_row(state, row.as_ref()).await
}

/// Returns the active panel proxy URL if enabled for `ProxyScope::AiFallback`.
pub fn active_ai_fallback_proxy_url() -> Option<Zeroizing<String>> {
    let snap = RUNTIME.read().ok()?;
    if !snap.apply_to.allows(ProxyScope::AiFallback) {
        return None;
    }
    snap.effective_url.clone()
}

// Private egress roots are opt-in for GitHub only. Never change system
// trust, disable certificate checks or accept a path from an API request.
fn github_roots(path: &Path) -> Result<Vec<reqwest::Certificate>, ()> {
    use std::io::Read;
    const MAX: u64 = 2 * 1024 * 1024;
    if !path.is_absolute() || !path.is_file() {
        return Err(());
    }
    let mut pem = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| ())?
        .take(MAX + 1)
        .read_to_end(&mut pem)
        .map_err(|_| ())?;
    if pem.len() as u64 > MAX {
        return Err(());
    }
    let roots = reqwest::Certificate::from_pem_bundle(&pem).map_err(|_| ())?;
    if roots.is_empty() || roots.len() > 512 {
        return Err(());
    }
    Ok(roots)
}

static GITHUB_ROOTS: LazyLock<Result<Vec<reqwest::Certificate>, ()>> = LazyLock::new(|| {
    match config::value("OPSLINK_GITHUB_CA_BUNDLE") {
        Ok(path) => github_roots(Path::new(&path)),
        Err(std::env::VarError::NotPresent) => Ok(Vec::new()),
        Err(_) => Err(()),
    }
});

fn apply_snapshot(mut builder: ClientBuilder, snap: &RuntimeSnapshot, scope: ProxyScope) -> AppResult<ClientBuilder> {
    if scope == ProxyScope::Github {
        let roots = GITHUB_ROOTS.as_ref()
            .map_err(|_| AppError::BadRequest("Cannot load configured GitHub CA bundle".into()))?;
        for cert in roots {
            builder = builder.add_root_certificate(cert.clone());
        }
    }
    if !snap.apply_to.allows(scope) {
        return Ok(builder.no_proxy());
    }
    let Some(ref raw_url) = snap.effective_url else {
        return Ok(builder.no_proxy());
    };
    let effective_proxy_addr = if is_ss_uri(raw_url.as_str()) {
        match snap.ss_relay_url.as_deref() {
            Some(local) => local.to_string(),
            None => return Ok(builder.no_proxy()),
        }
    } else {
        raw_url.to_string()
    };

    let mut proxy = Proxy::all(&effective_proxy_addr)
        .map_err(|e| AppError::BadRequest(format!("Invalid panel proxy configuration: {e}")))?;
    if let Some(np) = NoProxy::from_string(&snap.no_proxy) {
        proxy = proxy.no_proxy(Some(np));
    }
    Ok(builder.proxy(proxy))
}

/// Applies the active panel outbound proxy policy to a `reqwest::ClientBuilder`.
/// Always disables implicit system env proxy when panel mode is `direct` or scope is excluded.
pub fn apply_to_builder(builder: ClientBuilder, scope: ProxyScope) -> AppResult<ClientBuilder> {
    let snap = RUNTIME
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| RuntimeSnapshot::from_env_only());
    apply_snapshot(builder, &snap, scope)
}

/// Async variant that ensures Shadowsocks `ss://` relay is spawned/alive before building the client.
pub async fn apply_to_builder_async(
    state: &AppState,
    builder: ClientBuilder,
    scope: ProxyScope,
) -> AppResult<ClientBuilder> {
    let mut snap = RUNTIME
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| RuntimeSnapshot::from_env_only());
    if snap.apply_to.allows(scope)
        && let Some(ref raw_url) = snap.effective_url
        && is_ss_uri(raw_url.as_str())
    {
        let cfg = parse_ss_uri(raw_url.as_str())?;
        let (local, _) = state.ss_tunnels.get_or_spawn_cached(cfg).await?;
        snap.ss_relay_url = Some(local.clone());
        if let Ok(mut guard) = RUNTIME.write() {
            guard.ss_relay_url = Some(local);
        }
    }
    apply_snapshot(builder, &snap, scope)
}

#[derive(Debug, Serialize)]
pub struct PanelProxyResponse {
    pub mode: PanelProxyMode,
    pub effective_mode: &'static str,
    pub has_proxy: bool,
    pub proxy_masked: Option<String>,
    pub env_proxy_masked: Option<String>,
    pub config_source: String,
    pub no_proxy: String,
    pub apply_to: PanelProxyScopes,
    pub updated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdatePanelProxyRequest {
    pub mode: PanelProxyMode,
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub clear_proxy: bool,
    pub no_proxy: Option<String>,
    pub apply_to: Option<PanelProxyScopes>,
}

#[derive(Debug, Deserialize)]
pub struct TestPanelProxyRequest {
    pub mode: Option<PanelProxyMode>,
    pub proxy_url: Option<String>,
    pub no_proxy: Option<String>,
    pub target_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PanelProxyTestResponse {
    pub ok: bool,
    pub latency_ms: u64,
    pub status_code: Option<u16>,
    pub target_url: String,
    pub masked_proxy: Option<String>,
    pub bypassed_by_no_proxy: bool,
    pub message: String,
}

async fn build_response(state: &AppState) -> AppResult<PanelProxyResponse> {
    let row = read_db_row(state).await?;
    let (env_url, env_source) = detect_env_proxy();
    let env_proxy_masked = env_url.as_deref().map(mask_proxy_url);

    let (mode, stored_plain, no_proxy, apply_to, updated_at) = match row {
        Some(r) => {
            let plain = r
                .proxy_url_cipher
                .as_deref()
                .and_then(|c| decrypt_stored_url(&state.config.data_dir, c).ok());
            (
                r.mode,
                plain,
                normalize_no_proxy(&r.no_proxy),
                r.apply_to,
                r.updated_at,
            )
        }
        None => {
            let mode = config::value("OPSLINK_PROXY_MODE")
                .ok()
                .and_then(|v| PanelProxyMode::parse(&v))
                .unwrap_or(PanelProxyMode::Env);
            (
                mode,
                None,
                normalize_no_proxy(&detect_env_no_proxy()),
                PanelProxyScopes::default(),
                None,
            )
        }
    };

    let (effective_mode, active_masked, config_source) = match mode {
        PanelProxyMode::Direct => ("direct", None, "panel_direct".to_string()),
        PanelProxyMode::Custom => {
            if let Some(ref p) = stored_plain {
                ("custom", Some(mask_proxy_url(p.as_str())), "panel".to_string())
            } else {
                ("direct", None, "direct".to_string())
            }
        }
        PanelProxyMode::Env => {
            if env_proxy_masked.is_some() {
                ("env", env_proxy_masked.clone(), env_source)
            } else {
                ("direct", None, "direct".to_string())
            }
        }
    };

    Ok(PanelProxyResponse {
        mode,
        effective_mode,
        has_proxy: stored_plain.is_some(),
        proxy_masked: stored_plain
            .as_deref()
            .map(|s| mask_proxy_url(s.as_str()))
            .or(active_masked),
        env_proxy_masked,
        config_source,
        no_proxy,
        apply_to,
        updated_at,
    })
}

pub async fn get_settings(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
) -> AppResult<Json<PanelProxyResponse>> {
    Ok(Json(build_response(&state).await?))
}

pub async fn update_settings(
    State(state): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<UpdatePanelProxyRequest>,
) -> AppResult<Json<PanelProxyResponse>> {
    let existing = read_db_row(&state).await?;
    let next_cipher = if req.clear_proxy {
        None
    } else if let Some(raw_url) = req
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let normalized = validate_proxy_url(raw_url)?;
        Some(encrypt_stored_url(&state.config.data_dir, &normalized)?)
    } else {
        existing.as_ref().and_then(|e| e.proxy_url_cipher.clone())
    };

    if req.mode == PanelProxyMode::Custom && next_cipher.is_none() {
        return Err(AppError::BadRequest(
            "Custom proxy mode requires a valid proxy URL (http://, https://, socks5://, socks5h://, or ss://)"
                .into(),
        ));
    }

    let no_proxy = normalize_no_proxy(
        req.no_proxy
            .as_deref()
            .or_else(|| existing.as_ref().map(|e| e.no_proxy.as_str()))
            .unwrap_or(DEFAULT_NO_PROXY),
    );
    let apply_to = req
        .apply_to
        .or_else(|| existing.as_ref().map(|e| e.apply_to.clone()))
        .unwrap_or_default();
    let apply_to_json = serde_json::to_string(&apply_to)?;
    let mode_str = req.mode.as_str().to_string();
    let now = Utc::now().to_rfc3339();
    let actor = auth.session.identity.username.clone();
    let mode_audit = mode_str.clone();
    let cipher_for_db = next_cipher.clone();
    let no_proxy_for_db = no_proxy.clone();
    let now_for_db = now.clone();

    state
        .db
        .with_conn(move |c| {
            c.execute(
                "INSERT INTO panel_proxy_settings (id, mode, proxy_url_cipher, no_proxy, apply_to_json, updated_at) \
                 VALUES (1, ?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(id) DO UPDATE SET \
                   mode = excluded.mode, \
                   proxy_url_cipher = excluded.proxy_url_cipher, \
                   no_proxy = excluded.no_proxy, \
                   apply_to_json = excluded.apply_to_json, \
                   updated_at = excluded.updated_at",
                params![mode_str, cipher_for_db, no_proxy_for_db, apply_to_json, now_for_db],
            )?;
            let _ = c.execute(
                "INSERT INTO audit_logs(timestamp,category,host_id,action,summary,status,details_json) \
                 VALUES(?,'settings',NULL,'panel_proxy_update',?,'ok',?)",
                params![
                    now_for_db,
                    format!("{actor} · Updated panel proxy ({mode_audit})"),
                    serde_json::json!({"mode": mode_audit, "has_proxy": cipher_for_db.is_some()}).to_string()
                ],
            );
            Ok(())
        })
        .await?;

    let saved = StoredRow {
        mode: req.mode,
        proxy_url_cipher: next_cipher,
        no_proxy,
        apply_to,
        updated_at: Some(now),
    };
    refresh_runtime_from_row(&state, Some(&saved)).await?;
    Ok(Json(build_response(&state).await?))
}

pub async fn test_settings(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Json(req): Json<TestPanelProxyRequest>,
) -> AppResult<Json<PanelProxyTestResponse>> {
    let target = req
        .target_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_PROXY_PROBE_URL);
    let parsed_target = Url::parse(target)
        .map_err(|e| AppError::BadRequest(format!("Invalid target URL: {e}")))?;
    if !matches!(parsed_target.scheme(), "http" | "https") {
        return Err(AppError::BadRequest(
            "Target URL must use http:// or https://".into(),
        ));
    }

    let existing = read_db_row(&state).await?;
    let mode = req
        .mode
        .or_else(|| existing.as_ref().map(|e| e.mode))
        .unwrap_or(PanelProxyMode::Env);
    let no_proxy = normalize_no_proxy(
        req.no_proxy
            .as_deref()
            .or_else(|| existing.as_ref().map(|e| e.no_proxy.as_str()))
            .unwrap_or(DEFAULT_NO_PROXY),
    );

    let plain_proxy: Option<Zeroizing<String>> = match mode {
        PanelProxyMode::Direct => None,
        PanelProxyMode::Env => detect_env_proxy().0.map(Zeroizing::new),
        PanelProxyMode::Custom => {
            if let Some(draft) = req
                .proxy_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(Zeroizing::new(validate_proxy_url(draft)?))
            } else if let Some(c) = existing
                .as_ref()
                .and_then(|e| e.proxy_url_cipher.as_deref())
            {
                Some(decrypt_stored_url(&state.config.data_dir, c)?)
            } else {
                return Err(AppError::BadRequest(
                    "Enter a proxy URL or save one first to test custom mode".into(),
                ));
            }
        }
    };

    let bypassed = plain_proxy.is_some() && is_bypassed_by_no_proxy(target, &no_proxy);
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(15))
        .user_agent(concat!("OpsLink/", env!("CARGO_PKG_VERSION")));

    let mut _ephemeral_guard = None;
    let masked_proxy = if let Some(ref raw_url) = plain_proxy {
        if is_ss_uri(raw_url.as_str()) {
            let cfg = parse_ss_uri(raw_url.as_str())?;
            let masked = cfg.masked_uri();
            let (local_socks5h, guard) = state.ss_tunnels.spawn_ephemeral(cfg).await?;
            _ephemeral_guard = Some(guard);
            let mut proxy = Proxy::all(&local_socks5h)
                .map_err(|e| AppError::BadRequest(format!("Shadowsocks relay proxy error: {e}")))?;
            if let Some(np) = NoProxy::from_string(&no_proxy) {
                proxy = proxy.no_proxy(Some(np));
            }
            builder = builder.proxy(proxy);
            Some(masked)
        } else {
            let mut proxy = Proxy::all(raw_url.as_str())
                .map_err(|e| AppError::BadRequest(format!("Invalid proxy URL: {e}")))?;
            if let Some(np) = NoProxy::from_string(&no_proxy) {
                proxy = proxy.no_proxy(Some(np));
            }
            builder = builder.proxy(proxy);
            Some(mask_proxy_url(raw_url.as_str()))
        }
    } else {
        builder = builder.no_proxy();
        None
    };

    let client = builder
        .build()
        .map_err(|e| AppError::Internal(format!("Failed to build proxy test client: {e}")))?;
    let started = Instant::now();
    match client.get(target).send().await {
        Ok(resp) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            let code = resp.status().as_u16();
            let ok = code != 407 && code < 500;
            let message = if code == 407 {
                "Proxy authentication required (HTTP 407)".to_string()
            } else if bypassed {
                format!("Connected directly (bypassed by no_proxy · HTTP {code})")
            } else if ok {
                format!("Connected (HTTP {code})")
            } else {
                format!("HTTP {code}")
            };
            Ok(Json(PanelProxyTestResponse {
                ok,
                latency_ms,
                status_code: Some(code),
                target_url: target.to_string(),
                masked_proxy,
                bypassed_by_no_proxy: bypassed,
                message,
            }))
        }
        Err(err) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            let err_msg = if let Some(guard) = _ephemeral_guard.as_ref() {
                tokio::time::sleep(Duration::from_millis(20)).await;
                guard
                    .take_last_error()
                    .await
                    .map(|d| format!("Shadowsocks relay error: {d}"))
                    .unwrap_or_else(|| transport_error(&err).to_string())
            } else {
                transport_error(&err).to_string()
            };
            Ok(Json(PanelProxyTestResponse {
                ok: false,
                latency_ms,
                status_code: None,
                target_url: target.to_string(),
                masked_proxy,
                bypassed_by_no_proxy: bypassed,
                message: err_msg,
            }))
        }
    }
}

#[cfg(test)]
pub(crate) fn reset_runtime_for_test() {
    if let Ok(mut guard) = RUNTIME.write() {
        *guard = RuntimeSnapshot {
            mode: PanelProxyMode::Direct,
            effective_url: None,
            ss_relay_url: None,
            no_proxy: DEFAULT_NO_PROXY.to_string(),
            apply_to: PanelProxyScopes::default(),
            config_source: "direct".to_string(),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::db::Database;
    use tempfile::tempdir;

    #[test]
    fn no_proxy_normalization_and_matching() {
        let norm = normalize_no_proxy("*.internal, .corp.local\n10.0.0.5");
        assert!(norm.contains("localhost"));
        assert!(norm.contains("127.0.0.1"));
        assert!(norm.contains("::1"));
        assert!(norm.contains(".corp.local"));

        assert!(is_bypassed_by_no_proxy("http://127.0.0.1:8080/api", &norm));
        assert!(is_bypassed_by_no_proxy("https://git.corp.local/api", &norm));
        assert!(is_bypassed_by_no_proxy("https://corp.local/api", &norm));
        assert!(!is_bypassed_by_no_proxy("https://api.github.com/zen", &norm));
    }

    #[tokio::test]
    async fn persists_encrypted_panel_proxy_and_loads_while_vault_locked() {
        let dir = tempdir().unwrap();
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.path().to_path_buf();
        let db = Database::open(&cfg.db_path()).unwrap();
        let state = AppState::new(cfg.clone(), db);

        // Encrypt & store custom proxy directly via local key (no vault needed)
        let cipher = encrypt_stored_url(
            &state.config.data_dir,
            "socks5h://alice:s3cr3t@127.0.0.1:1080",
        )
        .unwrap();
        assert!(!cipher.contains("s3cr3t"));

        let now = Utc::now().to_rfc3339();
        state
            .db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO panel_proxy_settings (id, mode, proxy_url_cipher, no_proxy, apply_to_json, updated_at) \
                     VALUES (1, 'custom', ?1, 'localhost,127.0.0.1,.internal', '{\"github\":true,\"cloud\":false,\"sso_auth\":true,\"notifications\":true,\"ai_fallback\":true,\"mcp_external\":true}', ?2)",
                    params![cipher, now],
                )?;
                Ok(())
            })
            .await
            .unwrap();

        // Vault is completely locked — load_from_db must still succeed!
        assert!(!state.vault.is_unlocked().await);
        load_from_db(&state).await.unwrap();

        let fallback = active_ai_fallback_proxy_url().expect("ai_fallback enabled");
        assert_eq!(fallback.as_str(), "socks5h://alice:s3cr3t@127.0.0.1:1080");

        // Builders for enabled scopes and excluded scopes both build cleanly
        let gh = apply_to_builder(reqwest::Client::builder(), ProxyScope::Github)
            .unwrap()
            .build();
        assert!(gh.is_ok());
        let cloud = apply_to_builder(reqwest::Client::builder(), ProxyScope::Cloud)
            .unwrap()
            .build();
        assert!(cloud.is_ok());

        let resp = build_response(&state).await.unwrap();
        assert_eq!(resp.mode, PanelProxyMode::Custom);
        assert_eq!(resp.effective_mode, "custom");
        assert!(resp.has_proxy);
        assert_eq!(
            resp.proxy_masked.as_deref(),
            Some("socks5h://alice:***@127.0.0.1:1080")
        );
        assert!(!resp.apply_to.cloud);
        assert!(resp.apply_to.github);

        // Clean up global runtime snapshot after test
        reset_runtime_for_test();
    }
}

#[cfg(test)]
#[test]
fn github_private_roots_reject_missing_relative_or_empty_files() {
    assert!(github_roots(Path::new("cert.pem")).is_err());
    let file = tempfile::NamedTempFile::new().unwrap();
    assert!(github_roots(file.path()).is_err());
    std::fs::write(file.path(), b"wrong file type").unwrap();
    assert!(github_roots(file.path()).is_err());
    let path = file.path().to_owned();
    drop(file);
    assert!(github_roots(&path).is_err());
}
