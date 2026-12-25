use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::{Client, Proxy};
use serde::Serialize;
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

use crate::ai::shadowsocks::{EphemeralRelayGuard, SsTunnelManager, mask_ss_uri, parse_ss_uri};
use crate::db::Database;
use crate::db::models::ProxyMode;
use crate::error::{AppError, AppResult};
use crate::security::vault::VaultManager;

pub const GLOBAL_PROXY_AAD: &[u8] = b"ai_settings:global_proxy_url";
pub const DEFAULT_PROXY_PROBE_URL: &str = "https://www.gstatic.com/generate_204";

pub fn is_ss_uri(raw: &str) -> bool {
    let t = raw.trim();
    t.starts_with("ss://") || t.starts_with("SS://")
}

/// Validates a proxy URL supporting `http://`, `https://`, `socks5://`, `socks5h://`, and
/// Shadowsocks `ss://` (SIP002 & legacy AEAD / Shadowsocks-2022).
pub fn validate_proxy_url(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if is_ss_uri(trimmed) {
        let _ = parse_ss_uri(trimmed)?;
        return Ok(trimmed.to_string());
    }

    let parsed = Url::parse(trimmed).map_err(|e| {
        AppError::BadRequest(format!(
            "Invalid proxy URL (expected http://, https://, socks5://, socks5h://, or ss://): {e}"
        ))
    })?;

    match parsed.scheme() {
        "http" | "https" | "socks5" | "socks5h" => {}
        other => {
            return Err(AppError::BadRequest(format!(
                "Unsupported proxy scheme '{other}'; allowed schemes: http, https, socks5, socks5h, ss"
            )));
        }
    }

    if parsed.host_str().is_none() {
        return Err(AppError::BadRequest(
            "Proxy URL must include a host".to_string(),
        ));
    }

    Ok(parsed.to_string())
}

/// Returns a safe display string with any embedded proxy password / Shadowsocks key masked.
pub fn mask_proxy_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if is_ss_uri(trimmed) {
        return mask_ss_uri(trimmed);
    }
    let Ok(mut parsed) = Url::parse(trimmed) else {
        return "[invalid-proxy-url]".to_string();
    };
    if parsed.password().is_some() {
        let _ = parsed.set_password(Some("***"));
    } else if !parsed.username().is_empty() {
        let _ = parsed.set_username("***");
    }
    parsed.to_string()
}

pub struct ResolvedHttpClient {
    pub client: Client,
    pub effective_mode: ProxyMode,
    pub masked_proxy: Option<String>,
    ss_last_error: Option<Arc<Mutex<Option<String>>>>,
    _ephemeral_guard: Option<EphemeralRelayGuard>,
}

/// Builds a `reqwest::Client` strictly obeying the provider's proxy policy:
/// - `Direct`: disables all proxies (including environment proxies) via `.no_proxy()`.
/// - `Global`: uses the decrypted Vault global proxy if set (`http/https/socks5/socks5h/ss`), otherwise direct.
/// - `Custom`: requires and uses the provider's decrypted Vault custom proxy URL (`http/https/socks5/socks5h/ss`).
#[allow(clippy::too_many_arguments)]
pub async fn build_http_client(
    proxy_mode: ProxyMode,
    encrypted_custom_proxy: Option<&str>,
    custom_proxy_aad: Option<&[u8]>,
    db: &Database,
    vault: &VaultManager,
    ss_tunnels: &SsTunnelManager,
    connect_timeout: Duration,
    request_timeout: Duration,
    ephemeral_ss: bool,
) -> AppResult<ResolvedHttpClient> {
    let proxy_url_secret: Option<Zeroizing<String>> = match proxy_mode {
        ProxyMode::Direct => None,
        ProxyMode::Global => {
            if let Some(settings) = db.get_ai_settings().await?
                && let Some(enc) = settings.encrypted_global_proxy_url.as_deref()
            {
                Some(vault.decrypt(GLOBAL_PROXY_AAD, enc).await?)
            } else {
                crate::security::proxy::active_ai_fallback_proxy_url()
            }
        }
        ProxyMode::Custom => {
            let enc = encrypted_custom_proxy.ok_or_else(|| {
                AppError::BadRequest(
                    "Custom proxy mode selected, but no custom proxy URL is configured".to_string(),
                )
            })?;
            let aad = custom_proxy_aad
                .ok_or_else(|| AppError::Internal("missing custom proxy AAD".to_string()))?;
            Some(vault.decrypt(aad, enc).await?)
        }
    };

    build_client_from_plain_proxy(
        proxy_mode,
        proxy_url_secret.as_deref().map(String::as_str),
        ss_tunnels,
        connect_timeout,
        request_timeout,
        ephemeral_ss,
    )
    .await
}

pub async fn build_client_from_plain_proxy(
    effective_mode: ProxyMode,
    plain_proxy_url: Option<&str>,
    ss_tunnels: &SsTunnelManager,
    connect_timeout: Duration,
    request_timeout: Duration,
    ephemeral_ss: bool,
) -> AppResult<ResolvedHttpClient> {
    let mut builder = Client::builder()
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5
                || attempt
                    .previous()
                    .first()
                    .is_some_and(|url| url.origin() != attempt.url().origin())
            {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }))
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .user_agent(concat!("AegisSSH/", env!("CARGO_PKG_VERSION")));

    let mut ephemeral_guard = None;
    let mut ss_last_error: Option<Arc<Mutex<Option<String>>>> = None;

    let masked_proxy = match plain_proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_url) if is_ss_uri(raw_url) => {
            let cfg = parse_ss_uri(raw_url)?;
            let masked = cfg.masked_uri();
            let local_socks5h = if ephemeral_ss {
                let (url, guard) = ss_tunnels.spawn_ephemeral(cfg).await?;
                ephemeral_guard = Some(guard);
                url
            } else {
                let (url, err_slot) = ss_tunnels.get_or_spawn_cached(cfg).await?;
                ss_last_error = Some(err_slot);
                url
            };
            let proxy = Proxy::all(&local_socks5h).map_err(|e| {
                AppError::BadRequest(format!("Failed to initialize Shadowsocks relay proxy: {e}"))
            })?;
            builder = builder.proxy(proxy);
            Some(masked)
        }
        Some(raw_url) => {
            let normalized = validate_proxy_url(raw_url)?;
            let proxy = Proxy::all(&normalized)
                .map_err(|e| AppError::BadRequest(format!("Failed to initialize proxy: {e}")))?;
            builder = builder.proxy(proxy);
            Some(mask_proxy_url(&normalized))
        }
        None => {
            // Explicitly disable env proxy vars so `direct` is always truly direct.
            builder = builder.no_proxy();
            None
        }
    };

    let client = builder
        .build()
        .map_err(|e| AppError::Internal(format!("Failed to build HTTP client: {e}")))?;

    Ok(ResolvedHttpClient {
        client,
        effective_mode,
        masked_proxy,
        ss_last_error,
        _ephemeral_guard: ephemeral_guard,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectivityTestResult {
    pub ok: bool,
    pub latency_ms: u64,
    pub status_code: Option<u16>,
    pub target_url: String,
    pub proxy_mode: ProxyMode,
    pub masked_proxy: Option<String>,
    pub message: String,
}

/// Classify nested transport errors without exposing provider keys or proxy userinfo.
pub fn transport_error(e: &reqwest::Error) -> &'static str {
    use std::error::Error;
    if e.is_builder() {
        return "Invalid HTTP request · 无法构造请求，请检查地址及密钥中是否有无效字符";
    }
    if e.is_timeout() {
        return "Connection timed out · 连接超时，请检查路由和防火墙";
    }
    let mut cause = e.source();
    let mut tunnel = false;
    while let Some(err) = cause {
        let text = err.to_string().to_ascii_lowercase();
        if text.contains("connection refused") {
            return "TCP connection refused · 目标拒绝连接，请检查服务监听地址与端口";
        }
        if text.contains("dns") || text.contains("lookup address") {
            return "DNS lookup failed · 主机名解析失败";
        }
        if text.contains("certificate") || text.contains("tls") {
            return "TLS handshake failed · 请检查协议与证书";
        }
        if text.contains("connection reset")
            || text.contains("broken pipe")
            || text.contains("closed before")
            || text.contains("unexpected eof")
        {
            return "Connection closed · 对端提前断开连接，请检查协议、端口和反向代理";
        }
        if text.contains("http2") || text.contains("http/2") {
            return "HTTP/2 stream error · 请检查网关与反向代理的 HTTP/2 配置";
        }
        if text.contains("tunnel") || text.contains("proxy") {
            tunnel = true
        }
        cause = err.source()
    }
    if tunnel {
        return "Proxy tunnel failed · 请检查代理协议与认证";
    }
    if e.is_connect() {
        "Transport connection failed · 无法建立连接"
    } else {
        "HTTP request failed · 请求未完成"
    }
}

/// Probes `target_url` through `resolved.client`.
/// - When `accept_any_http_response == true` (used for proxy connectivity verification), any HTTP
///   response except `407 Proxy Authentication Required` and `5xx` proves end-to-end tunnel & TLS
///   connectivity (e.g. `204` from `gstatic/generate_204`, or `404` from a base API URL).
/// - When `accept_any_http_response == false` (used for AI provider API key verification), a `2xx`
///   HTTP status is strictly required.
pub async fn run_connectivity_probe(
    resolved: &ResolvedHttpClient,
    target_url: &str,
    headers: Vec<(&str, String)>,
    accept_any_http_response: bool,
) -> ConnectivityTestResult {
    let started = Instant::now();
    let mut req = resolved.client.get(target_url);
    for (k, v) in headers {
        req = req.header(k, v);
    }

    match req.send().await {
        Ok(resp) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            let code = resp.status().as_u16();
            let html = !accept_any_http_response
                && resp
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|s| s.to_ascii_lowercase().contains("text/html"));
            let ok = if accept_any_http_response {
                code != 407 && code < 500
            } else {
                resp.status().is_success() && !html
            };
            let msg = if code == 407 {
                "Proxy authentication required (HTTP 407)".to_string()
            } else if !accept_any_http_response && matches!(code, 401 | 403) {
                format!("HTTP {code} · API key or permission denied / 请检查模型密钥与访问权限")
            } else if !accept_any_http_response && matches!(code, 404 | 405) {
                format!("HTTP {code} · Model listing unavailable / 请检查接口路径或手动输入模型名")
            } else if html {
                format!(
                    "HTTP {code} · Expected model API, received HTML / 服务返回网页，请检查 API 路径或登录验证"
                )
            } else if ok {
                format!("Connected (HTTP {code})")
            } else {
                let body_snippet = resp
                    .text()
                    .await
                    .unwrap_or_default()
                    .chars()
                    .take(240)
                    .collect::<String>();
                if body_snippet.trim().is_empty() {
                    format!("HTTP {code}")
                } else {
                    format!("HTTP {code}: {}", body_snippet.trim())
                }
            };
            ConnectivityTestResult {
                ok,
                latency_ms,
                status_code: Some(code),
                target_url: target_url.to_string(),
                proxy_mode: resolved.effective_mode,
                masked_proxy: resolved.masked_proxy.clone(),
                message: msg,
            }
        }
        Err(err) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            let err_str = transport_error(&err);
            let ss_diag = if let Some(guard) = resolved._ephemeral_guard.as_ref() {
                // Give the relay task a brief moment to record its diagnostic reason.
                tokio::time::sleep(Duration::from_millis(20)).await;
                guard.take_last_error().await
            } else if let Some(slot) = resolved.ss_last_error.as_ref() {
                slot.lock().await.clone()
            } else {
                None
            };

            let message = if let Some(diag) = ss_diag {
                format!("Shadowsocks relay error: {diag}")
            } else if resolved
                .masked_proxy
                .as_deref()
                .unwrap_or(target_url)
                .contains("127.0.0.1")
                || resolved
                    .masked_proxy
                    .as_deref()
                    .unwrap_or(target_url)
                    .contains("localhost")
            {
                format!(
                    "{err_str} · Loopback is local to the OpsLink backend / 回环地址指向 OpsLink 后端所在的网络空间"
                )
            } else {
                err_str.to_string()
            };
            ConnectivityTestResult {
                ok: false,
                latency_ms,
                status_code: None,
                target_url: target_url.to_string(),
                proxy_mode: resolved.effective_mode,
                masked_proxy: resolved.masked_proxy.clone(),
                message,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    #[tokio::test]
    async fn validates_all_supported_proxy_schemes_and_masks_passwords() {
        let ss_userinfo = URL_SAFE_NO_PAD.encode("aes-256-gcm:supersecret");
        let ss_uri = format!("ss://{ss_userinfo}@10.0.0.8:8388#MyNode");

        for valid in [
            "http://127.0.0.1:7890",
            "http://user:pass@127.0.0.1:7890",
            "https://proxy.example.com:8443",
            "socks5://user:p%40ss@10.0.0.5:1080",
            "socks5h://admin:supersecret@127.0.0.1:1080",
            ss_uri.as_str(),
        ] {
            assert!(validate_proxy_url(valid).is_ok(), "should accept {valid}");
        }

        assert!(validate_proxy_url("ftp://127.0.0.1:21").is_err());
        assert!(validate_proxy_url("not-a-url").is_err());
        assert!(validate_proxy_url("ss://invalid-base64!!!").is_err());

        let masked = mask_proxy_url("socks5h://admin:supersecret@127.0.0.1:1080");
        assert!(!masked.contains("supersecret"));
        assert!(masked.contains("socks5h://admin:***@127.0.0.1:1080"));

        let masked_ss = mask_proxy_url(&ss_uri);
        assert!(!masked_ss.contains("supersecret"));
        assert_eq!(masked_ss, "ss://aes-256-gcm:***@10.0.0.8:8388#MyNode");

        let tunnels = SsTunnelManager::new();

        // Direct client builds cleanly
        let client = build_client_from_plain_proxy(
            ProxyMode::Direct,
            None,
            &tunnels,
            Duration::from_secs(5),
            Duration::from_secs(10),
            true,
        )
        .await
        .unwrap();
        assert!(client.masked_proxy.is_none());

        // socks5h client builds cleanly with auth
        let socks = build_client_from_plain_proxy(
            ProxyMode::Custom,
            Some("socks5h://alice:s3cr3t@127.0.0.1:1080"),
            &tunnels,
            Duration::from_secs(5),
            Duration::from_secs(10),
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            socks.masked_proxy.as_deref(),
            Some("socks5h://alice:***@127.0.0.1:1080")
        );

        // ss:// client spawns ephemeral loopback relay and masks credentials
        let ss_client = build_client_from_plain_proxy(
            ProxyMode::Custom,
            Some(&ss_uri),
            &tunnels,
            Duration::from_secs(5),
            Duration::from_secs(10),
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            ss_client.masked_proxy.as_deref(),
            Some("ss://aes-256-gcm:***@10.0.0.8:8388#MyNode")
        );
    }
}
