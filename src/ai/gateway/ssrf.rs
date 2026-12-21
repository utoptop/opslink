//! SSRF protection and administrator-managed LAN/intranet allowlist.
//!
//! Blocks loopback, link-local, cloud metadata (`169.254.169.254`), and RFC1918 private
//! ranges by default for external fetches, remote MCP servers, and custom providers.
//! Local/intranet providers (Ollama, vLLM, LM Studio, Nexus) consult an explicit
//! administrator-configured host/CIDR allowlist stored in `settings(key='ai_lan_allowlist')`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::db::Database;
use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LanAllowlistPolicy {
    /// Allowed hostnames, IPs, or `host:port` patterns (e.g. `127.0.0.1`, `localhost`, `192.168.1.50`, `10.0.0.0/8`, `ollama.internal`).
    pub entries: Vec<String>,
}

pub async fn get_lan_allowlist(db: &Database) -> AppResult<LanAllowlistPolicy> {
    db.with_conn(|c| {
        let raw: Option<String> = c
            .query_row(
                "SELECT value FROM settings WHERE key = 'ai_lan_allowlist'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(s) = raw
            && let Ok(parsed) = serde_json::from_str::<LanAllowlistPolicy>(&s)
        {
            return Ok(parsed);
        }
        Ok(LanAllowlistPolicy { entries: vec![] })
    })
    .await
}

pub async fn save_lan_allowlist(db: &Database, entries: Vec<String>) -> AppResult<LanAllowlistPolicy> {
    let cleaned: Vec<String> = entries
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s.len() <= 128 && !s.contains(char::is_whitespace))
        .take(64)
        .collect();
    let policy = LanAllowlistPolicy { entries: cleaned };
    let serialized = serde_json::to_string(&policy)?;
    db.with_conn(move |c| {
        c.execute(
            "INSERT OR REPLACE INTO settings(key, value) VALUES('ai_lan_allowlist', ?1)",
            [serialized],
        )?;
        Ok(())
    })
    .await?;
    Ok(policy)
}

pub fn is_private_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => is_private_v6(v6),
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local() // includes 169.254.169.254 cloud metadata
        || v4.is_broadcast()
        || v4.is_unspecified()
        || v4.is_multicast()
        || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT / Tailscale 100.64.0.0/10
}

fn is_private_v6(v6: Ipv6Addr) -> bool {
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || ((v6.segments()[0] & 0xfe00) == 0xfc00) // unique local fc00::/7
        || ((v6.segments()[0] & 0xffc0) == 0xfe80) // link-local fe80::/10
        || v6.to_ipv4_mapped().is_some_and(is_private_v4)
}

fn is_cloud_metadata_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "169.254.169.254"
        || h == "metadata.google.internal"
        || h == "metadata"
        || h == "100.100.100.200"
}

fn matches_allowlist_entry(host: &str, port: Option<u16>, entry: &str) -> bool {
    let e = entry.trim().to_ascii_lowercase();
    if e.is_empty() {
        return false;
    }
    // Check host:port exact match
    if let Some((eh, ep)) = e.rsplit_once(':')
        && let Ok(p) = ep.parse::<u16>()
        && !e.contains('/')
        && !e.contains('[')
    {
        return eh == host && port == Some(p);
    }
    // Check IPv4 CIDR match (e.g. 10.0.0.0/8, 192.168.1.0/24)
    if let Some((net_s, prefix_s)) = e.split_once('/')
        && let (Ok(net_ip), Ok(prefix), Ok(host_ip)) = (
            net_s.parse::<Ipv4Addr>(),
            prefix_s.parse::<u32>(),
            host.parse::<Ipv4Addr>(),
        )
        && prefix <= 32
    {
        let mask = if prefix == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix)
        };
        return (u32::from(net_ip) & mask) == (u32::from(host_ip) & mask);
    }
    // Exact hostname/IP or suffix wildcard (*.corp.local)
    if let Some(suffix) = e.strip_prefix("*.") {
        return host == suffix || host.ends_with(&format!(".{suffix}"));
    }
    host == e
}

/// Validates an outbound URL against SSRF rules and the administrator LAN allowlist.
/// Cloud metadata endpoints are ALWAYS blocked even if a broad CIDR is allowlisted.
pub async fn validate_outbound_url(
    db: &Database,
    raw_url: &str,
    allow_lan_if_listed: bool,
    purpose: &str,
) -> AppResult<Url> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|e| AppError::BadRequest(format!("Invalid URL for {purpose}: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AppError::BadRequest(format!(
            "Unsupported URL scheme '{}' for {purpose} (only http/https allowed)",
            parsed.scheme()
        )));
    }
    let Some(host_raw) = parsed.host_str() else {
        return Err(AppError::BadRequest(format!("URL missing host for {purpose}")));
    };
    let host = host_raw.trim_matches(['[', ']']).to_ascii_lowercase();
    if is_cloud_metadata_host(&host) {
        return Err(AppError::BadRequest(format!(
            "Blocked access to cloud metadata host '{host}' ({purpose})"
        )));
    }

    let is_local_name = host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal");
    let ip_is_private = host
        .parse::<IpAddr>()
        .is_ok_and(is_private_or_special_ip);

    if is_local_name || ip_is_private {
        if !allow_lan_if_listed {
            return Err(AppError::BadRequest(format!(
                "SSRF protection blocked private/loopback host '{host}' for {purpose}"
            )));
        }
        let policy = get_lan_allowlist(db).await?;
        let port = parsed.port_or_known_default();
        let allowed = policy
            .entries
            .iter()
            .any(|e| matches_allowlist_entry(&host, port, e));
        if !allowed {
            return Err(AppError::BadRequest(format!(
                "内网/本地地址 '{host}' 未在管理员白名单中（{purpose}）。请前往「AI 管理中心 → 安全与内网白名单」显式添加该地址或网段。"
            )));
        }
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocks_private_ips_unless_explicitly_allowlisted_and_always_blocks_metadata() {
        let db = Database::open_in_memory().unwrap();
        assert!(validate_outbound_url(&db, "http://169.254.169.254/latest/meta-data", true, "test").await.is_err());
        assert!(validate_outbound_url(&db, "http://127.0.0.1:11434/api/tags", true, "ollama").await.is_err());
        assert!(validate_outbound_url(&db, "https://api.openai.com/v1/models", false, "openai").await.is_ok());

        save_lan_allowlist(&db, vec!["127.0.0.1:11434".into(), "192.168.1.0/24".into()]).await.unwrap();
        assert!(validate_outbound_url(&db, "http://127.0.0.1:11434/api/tags", true, "ollama").await.is_ok());
        assert!(validate_outbound_url(&db, "http://127.0.0.1:9999/secret", true, "ollama").await.is_err());
        assert!(validate_outbound_url(&db, "http://192.168.1.42:8000/v1", true, "vllm").await.is_ok());
        // Metadata stays blocked even with allowlist entries
        assert!(validate_outbound_url(&db, "http://169.254.169.254/latest", true, "mcp").await.is_err());
    }
}
