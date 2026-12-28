use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind_addr: String,
    pub data_dir: PathBuf,
    pub vault_idle_timeout_secs: u64,
    pub session_ttl_secs: u64,
    pub secure_cookie: bool,
    pub monitor_bg_interval_secs: u64,
    pub monitor_ws_interval_secs: u64,
    pub monitor_retention_hours: i64,
}

impl Config {
    pub fn from_env() -> Self {
        let bind_addr = value("AEGIS_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
        let data_dir = value("AEGIS_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("./data"));
        let vault_idle_timeout_secs = value("AEGIS_VAULT_IDLE_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v >= 60)
            .unwrap_or(1800);
        let session_ttl_secs = value("AEGIS_SESSION_TTL_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v >= 300)
            .unwrap_or(86400);
        let secure_cookie = value("AEGIS_SECURE_COOKIE")
            .ok()
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let monitor_bg_interval_secs = value("AEGIS_MONITOR_BG_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(|v| v.clamp(15, 300))
            .unwrap_or(20);
        let monitor_ws_interval_secs = value("AEGIS_MONITOR_WS_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(|v| v.clamp(1, 30))
            .unwrap_or(2);
        let monitor_retention_hours = value("AEGIS_MONITOR_RETENTION_HOURS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .map(|v| v.clamp(1, 24 * 30))
            .unwrap_or(24);

        Self {
            bind_addr,
            data_dir,
            vault_idle_timeout_secs,
            session_ttl_secs,
            secure_cookie,
            monitor_bg_interval_secs,
            monitor_ws_interval_secs,
            monitor_retention_hours,
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("aegis.db")
    }
}

use anyhow::{Context, ensure};
use std::{collections::HashMap, path::Path, sync::OnceLock};
type Settings = HashMap<String, String>;
static FILE: OnceLock<Settings> = OnceLock::new();

/// All subsystems read the same immutable snapshot. A file is authoritative:
/// unset fields cannot be injected by Compose or inherited from the host.
pub fn value(key: impl AsRef<str>) -> Result<String, std::env::VarError> {
    let key = key.as_ref();
    match FILE.get() {
        Some(values) => values
            .get(key)
            .cloned()
            .ok_or(std::env::VarError::NotPresent),
        None => std::env::var(key), // compatibility for standalone development and test processes
    }
}

pub fn file_loaded() -> bool {
    FILE.get().is_some()
}

pub fn initialize(args: &mut Vec<String>) -> anyhow::Result<()> {
    let explicit = args.iter().position(|v| v == "--config");
    let path = if let Some(index) = explicit {
        ensure!(
            args.len() > index + 1 && args.iter().filter(|s| *s == "--config").count() == 1,
            "Expected --config <path>"
        );
        let path = PathBuf::from(&args[index + 1]);
        args.drain(index..=index + 1);
        path
    } else if Path::new("opslink.toml").try_exists()? {
        PathBuf::from("opslink.toml")
    } else {
        let installed = PathBuf::from("/etc/opslink/opslink.toml");
        if !installed.try_exists()? {
            return Ok(());
        }
        installed
    };
    let file =
        std::fs::File::open(&path).with_context(|| format!("Cannot open {}", path.display()))?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= 1024 * 1024,
        "Expected a regular opslink.toml under 1 MiB"
    );
    let source = zeroize::Zeroizing::new(std::io::read_to_string(file)?);
    let settings = parse(&source)?;
    FILE.set(settings)
        .map_err(|_| anyhow::anyhow!("Settings already loaded"))?;
    Ok(())
}

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Flag,
    Integer(i64, i64),
    Price,
    Object,
}
fn field(section: &str, name: &str) -> Option<(String, Kind)> {
    use Kind::*;
    let (id, kind) = match (section, name) {
        ("server", "bind") => ("AEGIS_BIND", Text),
        ("server", "data_dir") => ("AEGIS_DATA_DIR", Text),
        ("server", "public_url") => ("OPSLINK_PUBLIC_URL", Text),
        ("server", "github_ca_bundle") => ("OPSLINK_GITHUB_CA_BUNDLE", Text),
        ("server", "log") => ("RUST_LOG", Text),
        ("auth", "vault_idle_secs") => ("AEGIS_VAULT_IDLE_SECS", Integer(60, 315360000)),
        ("auth", "session_ttl_secs") => ("AEGIS_SESSION_TTL_SECS", Integer(300, 315360000)),
        ("auth", "login_cache_secs") => ("OPSLINK_LOGIN_CACHE_SECS", Integer(0, 86400)),
        ("auth", "secure_cookie") => ("AEGIS_SECURE_COOKIE", Flag),
        ("auth", "sso_key") => ("OPSLINK_SSO_KEY", Text),
        ("auth", "require_totp") => ("OPSLINK_REQUIRE_TOTP", Flag),
        ("github_app", "app_id") => ("OPSLINK_GITHUB_APP_ID", Integer(1, i64::MAX)),
        ("github_app", "slug" | "client_id" | "client_secret" | "private_key") => {
            return Some((
                format!("OPSLINK_GITHUB_APP_{}", name.to_ascii_uppercase()),
                Text,
            ));
        }
        ("database", "engine") => ("OPSLINK_DATABASE_ENGINE", Text),
        ("database", "url") => ("OPSLINK_DATABASE_URL", Text),
        ("github_oauth", "client_id") => ("OPSLINK_GITHUB_CLIENT_ID", Text),
        ("github_oauth", "client_secret") => ("OPSLINK_GITHUB_CLIENT_SECRET", Text),
        ("github_oauth", "redirect_uri") => ("OPSLINK_GITHUB_REDIRECT_URI", Text),
        ("github", "client_id") => ("OPSLINK_GITHUB_SSO_CLIENT_ID", Text),
        ("github", "client_secret") => ("OPSLINK_GITHUB_SSO_CLIENT_SECRET", Text),
        ("google", "client_id") => ("OPSLINK_GOOGLE_CLIENT_ID", Text),
        ("google", "client_secret") => ("OPSLINK_GOOGLE_CLIENT_SECRET", Text),
        (
            "cloudflare",
            "turnstile_site_key" | "turnstile_secret" | "turnstile_host" | "access_team"
            | "access_aud",
        )
        | ("notifications", "webhook" | "feishu" | "wecom" | "telegram" | "telegram_chat") => {
            return Some((format!("OPSLINK_{}", name.to_ascii_uppercase()), Text));
        }
        ("monitor", "background_secs") => ("AEGIS_MONITOR_BG_SECS", Integer(15, 300)),
        ("monitor", "websocket_secs") => ("AEGIS_MONITOR_WS_SECS", Integer(1, 30)),
        ("monitor", "retention_hours") => ("AEGIS_MONITOR_RETENTION_HOURS", Integer(1, 720)),
        ("inspection", "type" | "url" | "model" | "key") => {
            return Some((
                format!("OPSLINK_INSPECT_{}", name.to_ascii_uppercase()),
                Text,
            ));
        }
        ("unattended", "enabled") => ("OPSLINK_UNATTENDED_ENABLED", Flag),
        ("unattended", "key_file") => ("OPSLINK_UNATTENDED_KEY_FILE", Text),
        ("proxy", "mode") => ("OPSLINK_PROXY_MODE", Text),
        ("proxy", "url") => ("OPSLINK_PROXY_URL", Text),
        ("proxy", "no_proxy") => ("OPSLINK_NO_PROXY", Text),
        ("backup", "key") => ("OPSLINK_BACKUP_KEY", Text),
        ("diagnostics", "enabled") => ("OPSLINK_DIAGNOSTICS", Flag),
        ("diagnostics", "targets") => ("OPSLINK_DIAGNOSTIC_TARGETS", Object),
        ("agent", "default_ai_mode") => ("OPSLINK_DEFAULT_AI_MODE", Text),
        ("agent", key) => {
            let kind = match key {
                "enabled" | "auto_resume" | "compact_snapshot" => Flag,
                "model_prices" => Object,
                "cost_budget" | "input_per_million" | "output_per_million" => Price,
                "max_input" | "max_output" | "max_rounds" | "max_tool_calls"
                | "max_parallel_tools" | "max_duration" | "max_active" | "approval_ttl"
                | "token_budget" | "max_retries" | "max_no_progress" | "context_tokens" => {
                    Integer(0, i64::MAX)
                }
                _ => return None,
            };
            return Some((format!("OPSLINK_AGENT_{}", key.to_ascii_uppercase()), kind));
        }
        _ => return None,
    };
    Some((id.to_string(), kind))
}

fn parse(source: &str) -> anyhow::Result<Settings> {
    // Never render parser snippets or input lines. They may contain client secrets.
    let tables = toml::from_str::<toml::Table>(source).map_err(|e| {
        let offset = e.span().map_or(0, |span| span.start);
        let line = 1 + source.bytes().take(offset).filter(|c| *c == b'\n').count();
        anyhow::anyhow!("Invalid opslink.toml near line {line}")
    })?;
    ensure!(!tables.is_empty(), "Empty opslink.toml");
    let mut out = Settings::new();
    for (section, table) in tables {
        ensure!(
            matches!(
                section.as_str(),
                "server"
                    | "auth"
                    | "monitor"
                    | "github_oauth"
                    | "github_app"
                    | "database"
                    | "github"
                    | "google"
                    | "unattended"
                    | "proxy"
                    | "backup"
                    | "agent"
                    | "cloudflare"
                    | "diagnostics"
                    | "inspection"
                    | "notifications"
            ),
            "Unknown section in opslink.toml"
        );
        let fields = table.as_table().context("Expected configuration section")?;
        for (key, v) in fields {
            let (id, kind) =
                field(&section, key).with_context(|| format!("Unknown field in [{section}]"))?;
            let text = match (kind, v) {
                (Kind::Text, toml::Value::String(s)) if s.trim().is_empty() => {
                    ensure!(
                        !matches!(key.as_str(), "bind" | "data_dir"),
                        "Empty {section}.{key}"
                    );
                    continue;
                }
                (Kind::Text, toml::Value::String(s)) => s.clone(),
                (Kind::Flag, toml::Value::Boolean(b)) => b.to_string(),
                (Kind::Integer(min, max), toml::Value::Integer(i)) if (min..=max).contains(i) => {
                    i.to_string()
                }
                (Kind::Price, toml::Value::Float(f)) if f.is_finite() && *f >= 0.0 => f.to_string(),
                (Kind::Price, toml::Value::Integer(i)) if *i >= 0 => i.to_string(),
                (Kind::Object, toml::Value::Table(t)) => serde_json::to_string(t)?,
                _ => anyhow::bail!("Invalid type or range for {section}.{key}"),
            };
            out.insert(id, text);
        }
    }
    if out
        .get("OPSLINK_UNATTENDED_ENABLED")
        .is_some_and(|v| v == "true")
    {
        ensure!(
            out.get("OPSLINK_UNATTENDED_KEY_FILE")
                .is_some_and(|p| Path::new(p).is_absolute()),
            "unattended.enabled requires an absolute unattended.key_file"
        );
    }
    for (a, b, section) in [
        (
            "OPSLINK_GITHUB_CLIENT_ID",
            "OPSLINK_GITHUB_CLIENT_SECRET",
            "github_oauth",
        ),
        (
            "OPSLINK_GITHUB_SSO_CLIENT_ID",
            "OPSLINK_GITHUB_SSO_CLIENT_SECRET",
            "github",
        ),
        (
            "OPSLINK_GOOGLE_CLIENT_ID",
            "OPSLINK_GOOGLE_CLIENT_SECRET",
            "google",
        ),
        (
            "OPSLINK_ACCESS_TEAM",
            "OPSLINK_ACCESS_AUD",
            "cloudflare access",
        ),
        (
            "OPSLINK_TURNSTILE_SITE_KEY",
            "OPSLINK_TURNSTILE_SECRET",
            "cloudflare turnstile",
        ),
    ] {
        ensure!(
            out.contains_key(a) == out.contains_key(b),
            "Incomplete {section} credentials"
        );
    }
    if let Some(client) = out.get("OPSLINK_GITHUB_CLIENT_ID") {
        ensure!(
            Some(client) != out.get("OPSLINK_GITHUB_SSO_CLIENT_ID")
                && Some(client) != out.get("OPSLINK_GITHUB_APP_CLIENT_ID"),
            "Resource OAuth requires a separate GitHub OAuth App"
        );
        let origin = out
            .get("OPSLINK_PUBLIC_URL")
            .context("GitHub resource OAuth requires server.public_url")?;
        if let Some(callback) = out.get("OPSLINK_GITHUB_REDIRECT_URI") {
            ensure!(
                callback
                    == &format!(
                        "{}/api/v1/github/oauth/callback",
                        origin.trim_end_matches('/')
                    ),
                "GitHub resource OAuth callback must match server.public_url"
            );
        }
    }
    let app_fields = ["ID", "SLUG", "CLIENT_ID", "CLIENT_SECRET", "PRIVATE_KEY"];
    let configured = app_fields
        .iter()
        .filter(|key| out.contains_key(&format!("OPSLINK_GITHUB_APP_{key}")))
        .count();
    ensure!(
        configured == 0 || (configured == 5 && out.contains_key("OPSLINK_PUBLIC_URL")),
        "Complete [github_app] and server.public_url for project access"
    );
    if configured != 0 {
        ensure!(
            out.get("OPSLINK_GITHUB_SSO_CLIENT_ID") != out.get("OPSLINK_GITHUB_APP_CLIENT_ID"),
            "GitHub sign-in and the repository GitHub App require different client IDs"
        );
    }
    match out
        .get("OPSLINK_DATABASE_ENGINE")
        .map(String::as_str)
        .unwrap_or("sqlite")
    {
        "sqlite" => ensure!(
            !out.contains_key("OPSLINK_DATABASE_URL"),
            "Remove database.url for SQLite"
        ),
        "postgres" | "postgresql" => {
            let uri = out
                .get("OPSLINK_DATABASE_URL")
                .context("PostgreSQL requires database.url")?;
            let u = url::Url::parse(uri).context("Invalid database.url")?;
            ensure!(
                matches!(u.scheme(), "postgres" | "postgresql")
                    && u.has_host()
                    && u.path().len() > 1
                    && !u.username().is_empty()
                    && u.fragment().is_none(),
                "Expected PostgreSQL URL with explicit user, host and database"
            );
            let mode = u
                .query_pairs()
                .filter(|(k, _)| k == "sslmode")
                .map(|(_, v)| v.into_owned())
                .collect::<Vec<_>>();
            ensure!(
                mode.len() == 1 && matches!(mode[0].as_str(), "disable" | "verify-full"),
                "Set sslmode=verify-full or explicitly choose sslmode=disable on a trusted local link"
            );
        }
        _ => anyhow::bail!("Unknown database.engine"),
    }
    if let Some(raw) = out.get("OPSLINK_PUBLIC_URL") {
        let u = url::Url::parse(raw).context("Invalid server.public_url")?;
        ensure!(
            u.has_host()
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
                && u.path() == "/"
                && (u.scheme() == "https"
                    || (u.scheme() == "http"
                        && matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))),
            "Expected HTTPS origin for server.public_url"
        );
        if u.scheme() == "https" {
            out.insert("AEGIS_SECURE_COOKIE".into(), "true".into());
        }
    } else {
        ensure!(
            !out.contains_key("OPSLINK_GOOGLE_CLIENT_ID")
                && !out.contains_key("OPSLINK_GITHUB_SSO_CLIENT_ID"),
            "OAuth requires server.public_url"
        );
    }
    if let Some(key) = out.get("OPSLINK_SSO_KEY") {
        ensure!(
            key.len() == 64
                && key.bytes().any(|b| b != b'0')
                && key.bytes().all(|b| b.is_ascii_hexdigit()),
            "Invalid auth.sso_key"
        );
        ensure!(
            !out.get("OPSLINK_BACKUP_KEY")
                .is_some_and(|b| b.eq_ignore_ascii_case(key)),
            "Use different auth.sso_key and backup.key"
        );
    }
    if let Some(key) = out.get("OPSLINK_BACKUP_KEY") {
        ensure!(
            key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()),
            "Invalid backup.key"
        )
    }
    if let Some(cache) = out.get("OPSLINK_LOGIN_CACHE_SECS") {
        ensure!(
            cache == "0" || cache.parse::<i64>()? >= 60,
            "auth.login_cache_secs must be 0 or at least 60"
        )
    }
    if let Some(log) = out.get("RUST_LOG") {
        ensure!(
            tracing_subscriber::EnvFilter::try_new(log).is_ok(),
            "Invalid server.log"
        )
    }
    Ok(out)
}

#[cfg(test)]
mod file_tests {
    use super::*;
    #[test]
    fn file_is_complete_and_typed() {
        let sample = parse(include_str!("../opslink.toml.example")).unwrap();
        assert_eq!(sample["AEGIS_DATA_DIR"], "/data");
        assert!(!sample.contains_key("OPSLINK_GITHUB_SSO_CLIENT_ID"));
        let gh = "[server]\npublic_url='https://ops.example'\n[github_oauth]\nclient_id='resource'\nclient_secret='test'";
        assert_eq!(parse(gh).unwrap()["OPSLINK_GITHUB_CLIENT_ID"], "resource");
        assert!(
            parse(&format!(
                "{gh}\n[github]\nclient_id='resource'\nclient_secret='test'"
            ))
            .is_err()
        );
        assert!(parse(&format!("{gh}\nredirect_uri='https://other.example/'")).is_err());
        assert_eq!(sample["OPSLINK_LOGIN_CACHE_SECS"], "1800");
        let s=parse("[server]\npublic_url='https://ops.example'\n[github]\nclient_id='id'\nclient_secret='a$b#c'\n[agent.model_prices.demo]\ninput=2.5\n[diagnostics.targets.host]\nallow_patch=false").unwrap();
        assert_eq!(s["OPSLINK_GITHUB_SSO_CLIENT_SECRET"], "a$b#c");
        assert_eq!(s["AEGIS_SECURE_COOKIE"], "true");
        assert!(s["OPSLINK_AGENT_MODEL_PRICES"].contains("2.5"));
        assert!(s["OPSLINK_DIAGNOSTIC_TARGETS"].contains("false"));
    }
    #[test]
    fn invalid_or_partial_settings_fail_closed_without_echoing_secrets() {
        for s in [
            "",
            "[github]\nclient_secret='hidden'",
            "[server]\npublic_url='http://example.org'",
            "[cloudflare]\naccess_team='hidden'",
            "[auth]\nrequire_totp='false'",
            "[auth]\nsecure_cookies=true",
            "[server]\nbind='hidden",
            "[auth]\nlogin_cache_secs=2",
        ] {
            assert!(!parse(s).unwrap_err().to_string().contains("hidden"));
        }
    }
}
