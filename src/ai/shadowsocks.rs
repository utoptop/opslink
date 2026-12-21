use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::cipher::BlockCipherEncrypt;
use aes::{Aes128, Aes256};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use md5::{Digest as _, Md5};
use rand::Rng;
use serde::Serialize;
use serde_json::Value;
use sha1::Sha1;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, watch};
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};

const AEAD_TAG_LEN: usize = 16;
const MAX_AEAD_PAYLOAD_LEN: usize = 0x3FFF; // 16383 bytes per Shadowsocks AEAD spec
const SS2022_SUBKEY_CTX: &str = "shadowsocks 2022 session subkey";
const SS2022_IDENTITY_SUBKEY_CTX: &str = "shadowsocks 2022 identity subkey";
const SS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CACHED_RELAYS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
    Blake3Aes128Gcm2022,
    Blake3Aes256Gcm2022,
    Blake3ChaCha20Poly13052022,
}

impl SsCipher {
    pub fn parse(name: &str) -> AppResult<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20IetfPoly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Blake3Aes128Gcm2022),
            "2022-blake3-aes-256-gcm" => Ok(Self::Blake3Aes256Gcm2022),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Blake3ChaCha20Poly13052022),
            other => Err(AppError::BadRequest(format!(
                "Unsupported Shadowsocks cipher '{other}'. Supported AEAD ciphers: \
                 aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305, \
                 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, 2022-blake3-chacha20-poly1305"
            ))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20IetfPoly1305 => "chacha20-ietf-poly1305",
            Self::Blake3Aes128Gcm2022 => "2022-blake3-aes-128-gcm",
            Self::Blake3Aes256Gcm2022 => "2022-blake3-aes-256-gcm",
            Self::Blake3ChaCha20Poly13052022 => "2022-blake3-chacha20-poly1305",
        }
    }

    pub fn key_len(&self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Blake3Aes128Gcm2022 => 16,
            Self::Aes256Gcm
            | Self::ChaCha20IetfPoly1305
            | Self::Blake3Aes256Gcm2022
            | Self::Blake3ChaCha20Poly13052022 => 32,
        }
    }

    pub fn salt_len(&self) -> usize {
        self.key_len()
    }

    pub fn is_2022(&self) -> bool {
        matches!(
            self,
            Self::Blake3Aes128Gcm2022
                | Self::Blake3Aes256Gcm2022
                | Self::Blake3ChaCha20Poly13052022
        )
    }
}

#[derive(Clone)]
pub struct SsNodeConfig {
    pub method: SsCipher,
    pub password: Zeroizing<String>,
    pub host: String,
    pub port: u16,
    pub name: Option<String>,
    pub plugin: Option<String>,
}

struct DerivedKeyMaterial {
    /// Session master key (for classic AEAD: EVP_BytesToKey; for SS-2022: final uPSK).
    session_key: Zeroizing<Vec<u8>>,
    /// Ordered SS-2022 key chain (`[iPSK_0, ..., iPSK_{n-1}, uPSK]`) when EIH multi-user mode is used.
    ss2022_chain: Vec<Zeroizing<Vec<u8>>>,
}

impl SsNodeConfig {
    pub fn masked_uri(&self) -> String {
        let host_disp = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let base = format!("ss://{}:***@{}:{}", self.method.as_str(), host_disp, self.port);
        match self.name.as_deref().filter(|s| !s.is_empty()) {
            Some(tag) => format!("{base}#{tag}"),
            None => base,
        }
    }

    pub fn to_sip002_uri(&self) -> String {
        let userinfo = URL_SAFE_NO_PAD.encode(format!("{}:{}", self.method.as_str(), self.password.as_str()));
        let host_part = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut uri = format!("ss://{userinfo}@{host_part}:{}", self.port);
        if let Some(tag) = self.name.as_deref().filter(|s| !s.is_empty()) {
            uri.push('#');
            uri.push_str(&percent_encode_fragment(tag));
        }
        uri
    }

    fn cache_key(&self) -> String {
        let mut h = blake3::Hasher::new();
        h.update(self.method.as_str().as_bytes());
        h.update(&[0u8]);
        h.update(self.password.as_bytes());
        h.update(&[0u8]);
        h.update(self.host.as_bytes());
        h.update(&[0u8]);
        h.update(&self.port.to_be_bytes());
        h.finalize().to_hex().to_string()
    }

    fn derive_key_material(&self) -> AppResult<DerivedKeyMaterial> {
        let klen = self.method.key_len();
        if self.method.is_2022() {
            // Shadowsocks-2022: single base64 PSK or colon-separated EIH chain (`iPSK:uPSK` or `k0:k1:...`).
            let parts: Vec<&str> = self
                .password
                .as_str()
                .split(':')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if parts.is_empty() {
                return Err(AppError::BadRequest(
                    "Shadowsocks-2022 password cannot be empty".to_string(),
                ));
            }
            if parts.len() > 1 && self.method == SsCipher::Blake3ChaCha20Poly13052022 {
                return Err(AppError::BadRequest(
                    "Multi-user EIH (colon-separated PSKs) is only defined for 2022-blake3-aes-128-gcm and 2022-blake3-aes-256-gcm"
                        .to_string(),
                ));
            }
            let mut chain = Vec::with_capacity(parts.len());
            for (idx, part) in parts.iter().enumerate() {
                let decoded = decode_base64_flex(part).ok_or_else(|| {
                    AppError::BadRequest(format!(
                        "Shadowsocks-2022 key segment #{} is not valid base64",
                        idx + 1
                    ))
                })?;
                if decoded.len() != klen {
                    return Err(AppError::BadRequest(format!(
                        "Shadowsocks-2022 key segment #{} for {} must decode to {} bytes (got {})",
                        idx + 1,
                        self.method.as_str(),
                        klen,
                        decoded.len()
                    )));
                }
                chain.push(Zeroizing::new(decoded));
            }
            let session_key = chain.last().cloned().expect("non-empty chain");
            Ok(DerivedKeyMaterial {
                session_key,
                ss2022_chain: chain,
            })
        } else {
            Ok(DerivedKeyMaterial {
                session_key: Zeroizing::new(evp_bytes_to_key(self.password.as_bytes(), klen)),
                ss2022_chain: Vec::new(),
            })
        }
    }
}

/// Parses a single Shadowsocks `ss://` URI supporting both SIP002 (`ss://base64(method:pass)@host:port#tag`,
/// plain `ss://method:pass@host:port#tag`) and legacy (`ss://base64(method:pass@host:port)#tag`) formats.
pub fn parse_ss_uri(raw: &str) -> AppResult<SsNodeConfig> {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .strip_prefix("ss://")
        .or_else(|| trimmed.strip_prefix("SS://"))
        .ok_or_else(|| AppError::BadRequest("Shadowsocks URI must start with ss://".to_string()))?;

    // Extract optional #fragment tag first.
    let (main_part, name) = match without_scheme.split_once('#') {
        Some((before, frag)) => {
            let decoded = percent_decode(frag.trim());
            let clean = decoded.trim().to_string();
            (before, (!clean.is_empty()).then_some(clean))
        }
        None => (without_scheme, None),
    };

    // Extract optional ?query (e.g. ?plugin=...).
    let (body_part, plugin) = match main_part.split_once('?') {
        Some((before, query)) => {
            let mut plugin_val = None;
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=')
                    && k.eq_ignore_ascii_case("plugin")
                {
                    let dec = percent_decode(v);
                    if !dec.trim().is_empty() {
                        plugin_val = Some(dec);
                    }
                }
            }
            (before.trim_end_matches('/'), plugin_val)
        }
        None => (main_part.trim_end_matches('/'), None),
    };

    if body_part.is_empty() {
        return Err(AppError::BadRequest("Empty Shadowsocks URI".to_string()));
    }

    let (method_raw, password_raw, host_port_raw) = if let Some((userinfo, host_port)) =
        body_part.rsplit_once('@')
    {
        // SIP002 format: userinfo is either base64(method:password) or plain method:password.
        let (m, p) = if let Some((plain_m, plain_p)) = userinfo.split_once(':') {
            (percent_decode(plain_m), percent_decode(plain_p))
        } else {
            let decoded_bytes = decode_base64_flex(userinfo).ok_or_else(|| {
                AppError::BadRequest(
                    "Invalid base64 userinfo in ss:// URI (expected method:password)".to_string(),
                )
            })?;
            let decoded_str = String::from_utf8(decoded_bytes).map_err(|_| {
                AppError::BadRequest("Decoded ss:// userinfo is not valid UTF-8".to_string())
            })?;
            let (m, p) = decoded_str.split_once(':').ok_or_else(|| {
                AppError::BadRequest("Decoded ss:// userinfo missing ':' separator".to_string())
            })?;
            (m.to_string(), p.to_string())
        };
        (m, p, host_port.to_string())
    } else {
        // Legacy format: entire body is base64(method:password@host:port)
        let decoded_bytes = decode_base64_flex(body_part).ok_or_else(|| {
            AppError::BadRequest(
                "Invalid ss:// URI: missing '@' and body is not valid base64".to_string(),
            )
        })?;
        let decoded_str = String::from_utf8(decoded_bytes).map_err(|_| {
            AppError::BadRequest("Decoded legacy ss:// URI is not valid UTF-8".to_string())
        })?;
        let (userinfo, host_port) = decoded_str.rsplit_once('@').ok_or_else(|| {
            AppError::BadRequest(
                "Decoded legacy ss:// URI missing '@' separating credentials from host:port"
                    .to_string(),
            )
        })?;
        let (m, p) = userinfo.split_once(':').ok_or_else(|| {
            AppError::BadRequest("Decoded legacy ss:// URI missing ':' in method:password".to_string())
        })?;
        (m.to_string(), p.to_string(), host_port.to_string())
    };

    let (host, port) = parse_host_port(&host_port_raw)?;
    let method = SsCipher::parse(&method_raw)?;
    if password_raw.is_empty() {
        return Err(AppError::BadRequest(
            "Shadowsocks URI password cannot be empty".to_string(),
        ));
    }

    let cfg = SsNodeConfig {
        method,
        password: Zeroizing::new(password_raw),
        host,
        port,
        name,
        plugin,
    };

    // Validate key material (e.g. Shadowsocks-2022 PSK length / EIH chain) eagerly at parse time.
    let _ = cfg.derive_key_material()?;
    if let Some(p) = cfg.plugin.as_deref() {
        return Err(AppError::BadRequest(format!(
            "External SIP003 Shadowsocks plugin '{p}' is not supported in built-in pure-Rust mode; \
             use a direct AEAD ss:// node or connect via a local HTTP/SOCKS5 proxy instead"
        )));
    }

    Ok(cfg)
}

pub fn mask_ss_uri(raw: &str) -> String {
    match parse_ss_uri_lenient_for_mask(raw) {
        Some(masked) => masked,
        None => "ss://***".to_string(),
    }
}

fn parse_ss_uri_lenient_for_mask(raw: &str) -> Option<String> {
    if let Ok(cfg) = parse_ss_uri(raw) {
        return Some(cfg.masked_uri());
    }
    // Fallback mask even if cipher is unsupported/plugin present.
    let rest = raw
        .trim()
        .strip_prefix("ss://")
        .or_else(|| raw.trim().strip_prefix("SS://"))?;
    let (main, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(percent_decode(b))),
        None => (rest, None),
    };
    let main = main.split('?').next().unwrap_or(main).trim_end_matches('/');
    let host_port = if let Some((_, hp)) = main.rsplit_once('@') {
        hp.to_string()
    } else {
        let dec = String::from_utf8(decode_base64_flex(main)?).ok()?;
        let (_, hp) = dec.rsplit_once('@')?;
        hp.to_string()
    };
    Some(match frag.filter(|s| !s.is_empty()) {
        Some(tag) => format!("ss://***@{host_port}#{tag}"),
        None => format!("ss://***@{host_port}"),
    })
}

fn parse_host_port(raw: &str) -> AppResult<(String, u16)> {
    let trimmed = raw.trim().trim_end_matches('/');
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (ipv6, after) = rest.split_once("]:").ok_or_else(|| {
            AppError::BadRequest(format!("Invalid IPv6 host:port '{trimmed}' in ss:// URI"))
        })?;
        (ipv6.to_string(), after)
    } else {
        let (h, p) = trimmed.rsplit_once(':').ok_or_else(|| {
            AppError::BadRequest(format!("Missing :port in ss:// host '{trimmed}'"))
        })?;
        (h.to_string(), p)
    };
    if host.trim().is_empty() {
        return Err(AppError::BadRequest(
            "Shadowsocks host cannot be empty".to_string(),
        ));
    }
    let port: u16 = port_str.trim().parse().map_err(|_| {
        AppError::BadRequest(format!("Invalid Shadowsocks port '{port_str}'"))
    })?;
    if port == 0 {
        return Err(AppError::BadRequest(
            "Shadowsocks port must be 1..=65535".to_string(),
        ));
    }
    Ok((host.trim().to_string(), port))
}

fn decode_base64_flex(input: &str) -> Option<Vec<u8>> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    URL_SAFE_NO_PAD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| STANDARD.decode(&compact))
        .ok()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_fragment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// --- Subscription Parsing (Base64 ss:// list, plain ss:// lines, SIP008 JSON, Clash YAML) ---

#[derive(Debug, Clone, Serialize)]
pub struct ParsedSubscriptionNode {
    pub name: String,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub masked_uri: String,
    pub ss_uri: String,
    pub supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParsedSubscription {
    pub format: String,
    pub nodes: Vec<ParsedSubscriptionNode>,
    pub skipped_non_ss: usize,
}

/// Decodes a Shadowsocks subscription payload from SIP008 JSON, plain `ss://` lines,
/// Base64-encoded `ss://` lines, or Clash YAML `type: ss` proxy blocks.
pub fn parse_ss_subscription_content(raw: &str) -> AppResult<ParsedSubscription> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "Subscription content is empty".to_string(),
        ));
    }

    // 1. Try SIP008 JSON (`{ "servers": [ ... ] }`)
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && let Some(servers) = val
            .get("servers")
            .and_then(Value::as_array)
            .or_else(|| val.as_array())
    {
        let mut nodes = Vec::new();
        for (idx, item) in servers.iter().enumerate() {
            let Some(host) = item.get("server").and_then(Value::as_str).map(str::trim) else {
                continue;
            };
            let Some(port) = item.get("server_port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()) else {
                continue;
            };
            let Some(method) = item.get("method").and_then(Value::as_str).map(str::trim) else {
                continue;
            };
            let Some(password) = item.get("password").and_then(Value::as_str) else {
                continue;
            };
            let remarks = item
                .get("remarks")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("{host}:{port} #{}", idx + 1));
            let plugin = item
                .get("plugin")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());

            nodes.push(build_parsed_node(
                remarks,
                method,
                password,
                host,
                port,
                plugin,
            ));
        }
        if !nodes.is_empty() {
            return Ok(ParsedSubscription {
                format: "sip008-json".to_string(),
                nodes,
                skipped_non_ss: 0,
            });
        }
    }

    // 2. Check if text directly contains `ss://` lines
    if trimmed.contains("ss://") || trimmed.contains("SS://") {
        let (nodes, skipped) = extract_ss_lines(trimmed);
        if !nodes.is_empty() {
            return Ok(ParsedSubscription {
                format: "ss-uri-list".to_string(),
                nodes,
                skipped_non_ss: skipped,
            });
        }
    }

    // 3. Try base64-decoding the entire subscription body (standard Shadowsocks / V2Ray sub)
    if let Some(decoded_bytes) = decode_base64_flex(trimmed)
        && let Ok(decoded_text) = String::from_utf8(decoded_bytes)
        && (decoded_text.contains("ss://") || decoded_text.contains("SS://"))
    {
        let (nodes, skipped) = extract_ss_lines(&decoded_text);
        if !nodes.is_empty() {
            return Ok(ParsedSubscription {
                format: "base64-ss-sub".to_string(),
                nodes,
                skipped_non_ss: skipped,
            });
        }
    }

    // 4. Fallback: parse Clash / Mihomo YAML `type: ss` entries (inline `{...}` or indented lines)
    if trimmed.contains("proxies:") && trimmed.contains("type:") {
        let (nodes, skipped) = parse_clash_yaml_ss(trimmed);
        if !nodes.is_empty() {
            return Ok(ParsedSubscription {
                format: "clash-yaml-ss".to_string(),
                nodes,
                skipped_non_ss: skipped,
            });
        }
    }

    Err(AppError::BadRequest(
        "No Shadowsocks (ss://) nodes found in subscription content. \
         Supported formats: ss:// URIs, Base64 ss:// subscription, SIP008 JSON, and Clash YAML ss nodes."
            .to_string(),
    ))
}

fn extract_ss_lines(text: &str) -> (Vec<ParsedSubscriptionNode>, usize) {
    let mut nodes = Vec::new();
    let mut skipped_non_ss = 0usize;
    let mut seen_uris = std::collections::HashSet::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("ss://") || line.starts_with("SS://") {
            if !seen_uris.insert(line.to_string()) {
                continue;
            }
            match parse_ss_uri(line) {
                Ok(cfg) => {
                    let display_name = cfg
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("{}:{}", cfg.host, cfg.port));
                    nodes.push(ParsedSubscriptionNode {
                        name: display_name,
                        method: cfg.method.as_str().to_string(),
                        host: cfg.host.clone(),
                        port: cfg.port,
                        masked_uri: cfg.masked_uri(),
                        ss_uri: cfg.to_sip002_uri(),
                        supported: true,
                        unsupported_reason: None,
                    });
                }
                Err(err) => {
                    // Still surface unsupported cipher/plugin nodes transparently so user sees why.
                    let (name, host, port, method) = best_effort_ss_fields(line);
                    nodes.push(ParsedSubscriptionNode {
                        name,
                        method,
                        host,
                        port,
                        masked_uri: mask_ss_uri(line),
                        ss_uri: line.to_string(),
                        supported: false,
                        unsupported_reason: Some(err.to_string()),
                    });
                }
            }
        } else if line.contains("://") {
            skipped_non_ss += 1;
        }
    }

    (nodes, skipped_non_ss)
}

fn best_effort_ss_fields(raw: &str) -> (String, String, u16, String) {
    let rest = raw
        .trim()
        .strip_prefix("ss://")
        .or_else(|| raw.trim().strip_prefix("SS://"))
        .unwrap_or(raw);
    let (main, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(percent_decode(b))),
        None => (rest, None),
    };
    let main = main.split('?').next().unwrap_or(main).trim_end_matches('/');
    let (method, host, port) = if let Some((ui, hp)) = main.rsplit_once('@') {
        let m = if let Some((pm, _)) = ui.split_once(':') {
            percent_decode(pm)
        } else {
            decode_base64_flex(ui)
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|s| s.split_once(':').map(|(m, _)| m.to_string()))
                .unwrap_or_else(|| "unknown".to_string())
        };
        let (h, p) = parse_host_port(hp).unwrap_or_else(|_| (hp.to_string(), 0));
        (m, h, p)
    } else if let Some(dec) = decode_base64_flex(main).and_then(|b| String::from_utf8(b).ok())
        && let Some((ui, hp)) = dec.rsplit_once('@')
    {
        let m = ui
            .split_once(':')
            .map(|(m, _)| m.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let (h, p) = parse_host_port(hp).unwrap_or_else(|_| (hp.to_string(), 0));
        (m, h, p)
    } else {
        ("unknown".to_string(), "unknown".to_string(), 0)
    };
    let name = frag
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"));
    (name, host, port, method)
}

fn build_parsed_node(
    name: String,
    method: &str,
    password: &str,
    host: &str,
    port: u16,
    plugin: Option<&str>,
) -> ParsedSubscriptionNode {
    let userinfo = URL_SAFE_NO_PAD.encode(format!("{method}:{password}"));
    let host_part = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let mut uri = format!("ss://{userinfo}@{host_part}:{port}");
    if let Some(p) = plugin {
        uri.push_str(&format!("?plugin={}", percent_encode_fragment(p)));
    }
    if !name.is_empty() {
        uri.push('#');
        uri.push_str(&percent_encode_fragment(&name));
    }

    match parse_ss_uri(&uri) {
        Ok(cfg) => ParsedSubscriptionNode {
            name: cfg.name.clone().unwrap_or(name),
            method: cfg.method.as_str().to_string(),
            host: cfg.host.clone(),
            port: cfg.port,
            masked_uri: cfg.masked_uri(),
            ss_uri: cfg.to_sip002_uri(),
            supported: true,
            unsupported_reason: None,
        },
        Err(err) => ParsedSubscriptionNode {
            name,
            method: method.to_string(),
            host: host.to_string(),
            port,
            masked_uri: format!("ss://{method}:***@{host_part}:{port}"),
            ss_uri: uri,
            supported: false,
            unsupported_reason: Some(err.to_string()),
        },
    }
}

fn parse_clash_yaml_ss(text: &str) -> (Vec<ParsedSubscriptionNode>, usize) {
    let mut nodes = Vec::new();
    let mut skipped_non_ss = 0usize;

    // Handle inline flow-style items: `- { name: ..., type: ss, server: ..., port: 443, cipher: ..., password: ... }`
    let mut current_block: HashMap<String, String> = HashMap::new();
    let mut in_proxies = false;

    let flush_block = |block: &mut HashMap<String, String>,
                       nodes: &mut Vec<ParsedSubscriptionNode>,
                       skipped: &mut usize| {
        if block.is_empty() {
            return;
        }
        let ptype = block
            .get("type")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if ptype == "ss" {
            if let (Some(server), Some(port_s), Some(cipher), Some(password)) = (
                block.get("server"),
                block.get("port"),
                block.get("cipher"),
                block.get("password"),
            ) && let Ok(port) = port_s.parse::<u16>()
            {
                let name = block
                    .get("name")
                    .cloned()
                    .unwrap_or_else(|| format!("{server}:{port}"));
                let plugin = block.get("plugin").map(String::as_str);
                nodes.push(build_parsed_node(name, cipher, password, server, port, plugin));
            }
        } else if !ptype.is_empty() {
            *skipped += 1;
        }
        block.clear();
    };

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && !raw_line.starts_with('-') {
            flush_block(&mut current_block, &mut nodes, &mut skipped_non_ss);
            in_proxies = trimmed == "proxies:" || trimmed.starts_with("proxies:");
            continue;
        }
        if !in_proxies {
            continue;
        }

        if let Some(after_dash) = trimmed.strip_prefix('-') {
            let item = after_dash.trim();
            if item.starts_with('{') && item.ends_with('}') {
                flush_block(&mut current_block, &mut nodes, &mut skipped_non_ss);
                let inner = &item[1..item.len() - 1];
                let mut map = HashMap::new();
                for pair in split_flow_yaml_pairs(inner) {
                    if let Some((k, v)) = pair.split_once(':') {
                        map.insert(k.trim().to_ascii_lowercase(), unquote_yaml(v.trim()));
                    }
                }
                flush_block(&mut map, &mut nodes, &mut skipped_non_ss);
                continue;
            } else {
                flush_block(&mut current_block, &mut nodes, &mut skipped_non_ss);
                if let Some((k, v)) = item.split_once(':') {
                    current_block.insert(k.trim().to_ascii_lowercase(), unquote_yaml(v.trim()));
                }
                continue;
            }
        }

        if let Some((k, v)) = trimmed.split_once(':') {
            current_block.insert(k.trim().to_ascii_lowercase(), unquote_yaml(v.trim()));
        }
    }
    flush_block(&mut current_block, &mut nodes, &mut skipped_non_ss);

    (nodes, skipped_non_ss)
}

fn split_flow_yaml_pairs(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut brace_depth = 0i32;

    for (idx, ch) in input.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '{' | '[' if !in_single && !in_double => brace_depth += 1,
            '}' | ']' if !in_single && !in_double => brace_depth -= 1,
            ',' if !in_single && !in_double && brace_depth == 0 => {
                parts.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < input.len() {
        parts.push(&input[start..]);
    }
    parts
}

fn unquote_yaml(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

// --- Pure-Rust AEAD Crypto Engine (Classic Shadowsocks v1 + Shadowsocks-2022) ---

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let mut hasher = Md5::new();
        if let Some(p) = prev {
            hasher.update(p);
        }
        hasher.update(password);
        let digest: [u8; 16] = hasher.finalize().into();
        key.extend_from_slice(&digest);
        prev = Some(digest);
    }
    key.truncate(key_len);
    key
}

fn derive_session_subkey(cipher: SsCipher, master_key: &[u8], salt: &[u8]) -> AppResult<Zeroizing<Vec<u8>>> {
    let klen = cipher.key_len();
    if cipher.is_2022() {
        let mut material = Zeroizing::new(Vec::with_capacity(master_key.len() + salt.len()));
        material.extend_from_slice(master_key);
        material.extend_from_slice(salt);
        let derived = blake3::derive_key(SS2022_SUBKEY_CTX, &material);
        Ok(Zeroizing::new(derived[..klen].to_vec()))
    } else {
        let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
        let mut okm = Zeroizing::new(vec![0u8; klen]);
        hk.expand(b"ss-subkey", okm.as_mut())
            .map_err(|_| AppError::Internal("Shadowsocks HKDF-SHA1 expand failed".to_string()))?;
        Ok(okm)
    }
}

enum AeadInstance {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

impl AeadInstance {
    fn new(cipher: SsCipher, subkey: &[u8]) -> AppResult<Self> {
        match cipher {
            SsCipher::Aes128Gcm | SsCipher::Blake3Aes128Gcm2022 => {
                let c = Aes128Gcm::new_from_slice(subkey)
                    .map_err(|e| AppError::Internal(format!("aes-128-gcm init: {e}")))?;
                Ok(Self::Aes128(Box::new(c)))
            }
            SsCipher::Aes256Gcm | SsCipher::Blake3Aes256Gcm2022 => {
                let c = Aes256Gcm::new_from_slice(subkey)
                    .map_err(|e| AppError::Internal(format!("aes-256-gcm init: {e}")))?;
                Ok(Self::Aes256(Box::new(c)))
            }
            SsCipher::ChaCha20IetfPoly1305 | SsCipher::Blake3ChaCha20Poly13052022 => {
                let c = ChaCha20Poly1305::new_from_slice(subkey)
                    .map_err(|e| AppError::Internal(format!("chacha20poly1305 init: {e}")))?;
                Ok(Self::ChaCha20(Box::new(c)))
            }
        }
    }

    fn encrypt(&self, nonce_bytes: [u8; 12], plaintext: &[u8]) -> AppResult<Vec<u8>> {
        let nonce = Nonce::from(nonce_bytes);
        let payload = Payload {
            msg: plaintext,
            aad: &[],
        };
        match self {
            Self::Aes128(c) => c.encrypt(&nonce, payload),
            Self::Aes256(c) => c.encrypt(&nonce, payload),
            Self::ChaCha20(c) => c.encrypt(&nonce, payload),
        }
        .map_err(|_| AppError::Ssh("Shadowsocks AEAD encryption failed".to_string()))
    }

    fn decrypt(&self, nonce_bytes: [u8; 12], ciphertext: &[u8]) -> AppResult<Vec<u8>> {
        let nonce = Nonce::from(nonce_bytes);
        let payload = Payload {
            msg: ciphertext,
            aad: &[],
        };
        match self {
            Self::Aes128(c) => c.decrypt(&nonce, payload),
            Self::Aes256(c) => c.decrypt(&nonce, payload),
            Self::ChaCha20(c) => c.decrypt(&nonce, payload),
        }
        .map_err(|_| {
            AppError::Ssh(
                "Shadowsocks AEAD decryption failed (check cipher/password or server response)"
                    .to_string(),
            )
        })
    }
}

struct AeadStreamCrypto {
    aead: AeadInstance,
    nonce: [u8; 12],
}

impl AeadStreamCrypto {
    fn new(cipher: SsCipher, master_key: &[u8], salt: &[u8]) -> AppResult<Self> {
        let subkey = derive_session_subkey(cipher, master_key, salt)?;
        let aead = AeadInstance::new(cipher, &subkey)?;
        Ok(Self {
            aead,
            nonce: [0u8; 12],
        })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let current = self.nonce;
        // Little-endian 96-bit unsigned integer increment per Shadowsocks AEAD spec.
        for b in &mut self.nonce {
            let (next, overflow) = b.overflowing_add(1);
            *b = next;
            if !overflow {
                break;
            }
        }
        current
    }

    fn seal_raw(&mut self, plaintext: &[u8]) -> AppResult<Vec<u8>> {
        let n = self.next_nonce();
        self.aead.encrypt(n, plaintext)
    }

    fn open_raw(&mut self, ciphertext: &[u8]) -> AppResult<Vec<u8>> {
        let n = self.next_nonce();
        self.aead.decrypt(n, ciphertext)
    }

    async fn write_chunk<W: AsyncWriteExt + Unpin>(
        &mut self,
        writer: &mut W,
        payload: &[u8],
    ) -> AppResult<()> {
        for piece in payload.chunks(MAX_AEAD_PAYLOAD_LEN) {
            let len_be = (piece.len() as u16).to_be_bytes();
            let enc_len = self.seal_raw(&len_be)?;
            let enc_payload = self.seal_raw(piece)?;
            let mut frame = Vec::with_capacity(enc_len.len() + enc_payload.len());
            frame.extend_from_slice(&enc_len);
            frame.extend_from_slice(&enc_payload);
            writer
                .write_all(&frame)
                .await
                .map_err(|e| AppError::Ssh(format!("Shadowsocks write failed: {e}")))?;
        }
        Ok(())
    }

    async fn read_chunk<R: AsyncReadExt + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> AppResult<Option<Vec<u8>>> {
        let mut enc_len = [0u8; 2 + AEAD_TAG_LEN];
        if !read_exact_or_eof(reader, &mut enc_len).await? {
            return Ok(None);
        }
        let len_plain = self.open_raw(&enc_len)?;
        if len_plain.len() != 2 {
            return Err(AppError::Ssh("Invalid Shadowsocks chunk length block".to_string()));
        }
        let payload_len = (u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize) & MAX_AEAD_PAYLOAD_LEN;
        if payload_len == 0 {
            return Ok(None);
        }
        let mut enc_payload = vec![0u8; payload_len + AEAD_TAG_LEN];
        reader
            .read_exact(&mut enc_payload)
            .await
            .map_err(|e| AppError::Ssh(format!("Shadowsocks payload read failed: {e}")))?;
        let plain = self.open_raw(&enc_payload)?;
        Ok(Some(plain))
    }
}

async fn read_exact_or_eof<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> AppResult<bool> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        let n = reader
            .read(&mut buf[read_total..])
            .await
            .map_err(|e| AppError::Ssh(format!("Shadowsocks read error: {e}")))?;
        if n == 0 {
            if read_total == 0 {
                return Ok(false);
            }
            return Err(AppError::Ssh(
                "Unexpected EOF reading Shadowsocks frame".to_string(),
            ));
        }
        read_total += n;
    }
    Ok(true)
}

// --- In-Process Loopback SOCKS5 -> Shadowsocks Relay Manager ---

struct RelayEntry {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    last_error: Arc<Mutex<Option<String>>>,
    created_seq: u64,
}

/// Manages lightweight in-process loopback (`127.0.0.1:0`) SOCKS5-to-Shadowsocks TCP relays so
/// `reqwest::Client` (`socks5h://127.0.0.1:<port>`) can tunnel all HTTP/HTTPS requests over `ss://`
/// with remote DNS resolution and zero external binaries.
pub struct SsTunnelManager {
    relays: Mutex<HashMap<String, RelayEntry>>,
    seq: Mutex<u64>,
}

pub struct EphemeralRelayGuard {
    shutdown_tx: Option<watch::Sender<bool>>,
    last_error: Arc<Mutex<Option<String>>>,
}

impl EphemeralRelayGuard {
    pub async fn take_last_error(&self) -> Option<String> {
        self.last_error.lock().await.clone()
    }
}

impl Drop for EphemeralRelayGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

impl Default for SsTunnelManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SsTunnelManager {
    pub fn new() -> Self {
        Self {
            relays: Mutex::new(HashMap::new()),
            seq: Mutex::new(0),
        }
    }

    /// Returns a cached loopback `socks5h://127.0.0.1:<port>` URL and shared diagnostic error slot.
    pub async fn get_or_spawn_cached(
        &self,
        node: SsNodeConfig,
    ) -> AppResult<(String, Arc<Mutex<Option<String>>>)> {
        let key = node.cache_key();
        let mut guard = self.relays.lock().await;
        if let Some(existing) = guard.get(&key)
            && !*existing.shutdown_tx.borrow()
        {
            return Ok((
                format!("socks5h://{}", existing.local_addr),
                Arc::clone(&existing.last_error),
            ));
        }

        // Evict oldest relay if cache reached cap.
        if guard.len() >= MAX_CACHED_RELAYS
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, e)| e.created_seq)
                .map(|(k, _)| k.clone())
            && let Some(evicted) = guard.remove(&oldest_key)
        {
            let _ = evicted.shutdown_tx.send(true);
        }

        let (local_addr, shutdown_tx, last_error) = spawn_relay_listener(node).await?;
        let mut seq = self.seq.lock().await;
        *seq += 1;
        guard.insert(
            key,
            RelayEntry {
                local_addr,
                shutdown_tx,
                last_error: Arc::clone(&last_error),
                created_seq: *seq,
            },
        );
        Ok((format!("socks5h://{local_addr}"), last_error))
    }

    /// Spawns a single-use loopback relay torn down automatically when the returned guard drops.
    pub async fn spawn_ephemeral(
        &self,
        node: SsNodeConfig,
    ) -> AppResult<(String, EphemeralRelayGuard)> {
        let (local_addr, shutdown_tx, last_error) = spawn_relay_listener(node).await?;
        Ok((
            format!("socks5h://{local_addr}"),
            EphemeralRelayGuard {
                shutdown_tx: Some(shutdown_tx),
                last_error,
            },
        ))
    }

    /// Stops all active Shadowsocks relays (called on Vault lock / logout).
    pub async fn shutdown_all(&self) {
        let mut guard = self.relays.lock().await;
        for (_, entry) in guard.drain() {
            let _ = entry.shutdown_tx.send(true);
        }
    }
}

async fn spawn_relay_listener(
    node: SsNodeConfig,
) -> AppResult<(SocketAddr, watch::Sender<bool>, Arc<Mutex<Option<String>>>)> {
    let key_material = Arc::new(node.derive_key_material()?);
    let node_arc = Arc::new(node);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| AppError::Internal(format!("Failed binding loopback SS relay: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| AppError::Internal(format!("Failed reading SS relay addr: {e}")))?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let last_error = Arc::new(Mutex::new(None));

    let err_slot = Arc::clone(&last_error);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let Ok((client, _peer)) = accept_res else {
                        break;
                    };
                    let n = Arc::clone(&node_arc);
                    let km = Arc::clone(&key_material);
                    let err_ref = Arc::clone(&err_slot);
                    tokio::spawn(async move {
                        if let Err(err) = handle_socks5_connection(client, n, km).await {
                            let msg = err.to_string();
                            tracing::warn!(error = %msg, "Shadowsocks relay connection failed");
                            *err_ref.lock().await = Some(msg);
                        }
                    });
                }
            }
        }
    });

    Ok((local_addr, shutdown_tx, last_error))
}

async fn handle_socks5_connection(
    mut client: TcpStream,
    node: Arc<SsNodeConfig>,
    key_material: Arc<DerivedKeyMaterial>,
) -> AppResult<()> {
    let _ = client.set_nodelay(true);

    // 1. SOCKS5 method negotiation
    let mut ver_nmethods = [0u8; 2];
    client
        .read_exact(&mut ver_nmethods)
        .await
        .map_err(|e| AppError::Ssh(format!("SOCKS5 greeting read: {e}")))?;
    if ver_nmethods[0] != 0x05 {
        return Err(AppError::Ssh("Unsupported SOCKS version".to_string()));
    }
    let mut methods = vec![0u8; ver_nmethods[1] as usize];
    client
        .read_exact(&mut methods)
        .await
        .map_err(|e| AppError::Ssh(format!("SOCKS5 methods read: {e}")))?;
    // Respond: NO AUTHENTICATION REQUIRED (loopback only)
    client
        .write_all(&[0x05, 0x00])
        .await
        .map_err(|e| AppError::Ssh(format!("SOCKS5 greeting reply: {e}")))?;

    // 2. SOCKS5 CONNECT request -> wire-identical Shadowsocks target address header!
    let mut req_head = [0u8; 4];
    client
        .read_exact(&mut req_head)
        .await
        .map_err(|e| AppError::Ssh(format!("SOCKS5 request read: {e}")))?;
    if req_head[0] != 0x05 || req_head[1] != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(AppError::Ssh(
            "Only SOCKS5 CONNECT is supported by built-in Shadowsocks relay".to_string(),
        ));
    }

    let atyp = req_head[3];
    let mut target_addr_header = Vec::with_capacity(64);
    target_addr_header.push(atyp);

    match atyp {
        0x01 => {
            let mut v4 = [0u8; 4];
            client
                .read_exact(&mut v4)
                .await
                .map_err(|e| AppError::Ssh(format!("SOCKS5 IPv4 read: {e}")))?;
            target_addr_header.extend_from_slice(&v4);
            let _ = Ipv4Addr::from(v4);
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            client
                .read_exact(&mut len_b)
                .await
                .map_err(|e| AppError::Ssh(format!("SOCKS5 domain len read: {e}")))?;
            let mut domain = vec![0u8; len_b[0] as usize];
            client
                .read_exact(&mut domain)
                .await
                .map_err(|e| AppError::Ssh(format!("SOCKS5 domain read: {e}")))?;
            target_addr_header.push(len_b[0]);
            target_addr_header.extend_from_slice(&domain);
        }
        0x04 => {
            let mut v6 = [0u8; 16];
            client
                .read_exact(&mut v6)
                .await
                .map_err(|e| AppError::Ssh(format!("SOCKS5 IPv6 read: {e}")))?;
            target_addr_header.extend_from_slice(&v6);
            let _ = Ipv6Addr::from(v6);
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(AppError::Ssh(format!("Unsupported SOCKS5 ATYP {atyp}")));
        }
    }

    let mut port_be = [0u8; 2];
    client
        .read_exact(&mut port_be)
        .await
        .map_err(|e| AppError::Ssh(format!("SOCKS5 port read: {e}")))?;
    target_addr_header.extend_from_slice(&port_be);

    // 3. Connect to upstream Shadowsocks server
    let ss_stream = match timeout(
        SS_CONNECT_TIMEOUT,
        TcpStream::connect((node.host.as_str(), node.port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(AppError::Ssh(format!(
                "Failed connecting to Shadowsocks server {}:{}: {e}",
                node.host, node.port
            )));
        }
        Err(_) => {
            let _ = client
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(AppError::Ssh(format!(
                "Timed out connecting to Shadowsocks server {}:{}",
                node.host, node.port
            )));
        }
    };
    let _ = ss_stream.set_nodelay(true);

    // 4. Reply SOCKS5 success so reqwest starts TLS/HTTP immediately
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| AppError::Ssh(format!("SOCKS5 success reply: {e}")))?;

    // 5. Bidirectional encrypted Shadowsocks stream relay
    relay_encrypted_stream(client, ss_stream, node.method, &key_material, target_addr_header).await
}

/// Computes SIP022 Extensible Identity Headers (EIH) for multi-user Shadowsocks-2022
/// (`iPSK:uPSK` or chained `k0:k1:...`). Each 16-byte header is AES-ECB encrypted
/// `blake3(k_{i+1})[..16]` under `blake3_derive("shadowsocks 2022 identity subkey", k_i || salt)`.
fn build_ss2022_eih(
    cipher: SsCipher,
    key_chain: &[Zeroizing<Vec<u8>>],
    client_salt: &[u8],
) -> AppResult<Vec<u8>> {
    if key_chain.len() <= 1 {
        return Ok(Vec::new());
    }
    let klen = cipher.key_len();
    let mut headers = Vec::with_capacity((key_chain.len() - 1) * 16);

    for pair in key_chain.windows(2) {
        let ipsk = &pair[0];
        let upsk = &pair[1];

        let mut material = Zeroizing::new(Vec::with_capacity(ipsk.len() + client_salt.len()));
        material.extend_from_slice(ipsk);
        material.extend_from_slice(client_salt);
        let id_subkey = blake3::derive_key(SS2022_IDENTITY_SUBKEY_CTX, &material);

        let uh = blake3::hash(upsk);
        let mut block_arr = [0u8; 16];
        block_arr.copy_from_slice(&uh.as_bytes()[..16]);
        let mut block = aes::Block::from(block_arr);

        match cipher {
            SsCipher::Blake3Aes128Gcm2022 => {
                let c = Aes128::new_from_slice(&id_subkey[..klen])
                    .map_err(|e| AppError::Internal(format!("SS-2022 EIH AES-128 init: {e}")))?;
                c.encrypt_block(&mut block);
            }
            SsCipher::Blake3Aes256Gcm2022 => {
                let c = Aes256::new_from_slice(&id_subkey[..klen])
                    .map_err(|e| AppError::Internal(format!("SS-2022 EIH AES-256 init: {e}")))?;
                c.encrypt_block(&mut block);
            }
            _ => {
                return Err(AppError::BadRequest(
                    "SIP022 EIH requires 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm"
                        .to_string(),
                ));
            }
        }
        headers.extend_from_slice(block.as_slice());
    }

    Ok(headers)
}

async fn relay_encrypted_stream(
    client: TcpStream,
    ss_stream: TcpStream,
    cipher: SsCipher,
    key_material: &DerivedKeyMaterial,
    target_addr_header: Vec<u8>,
) -> AppResult<()> {
    let master_key = key_material.session_key.as_slice();
    let (mut client_read, mut client_write) = client.into_split();
    let (mut ss_read, mut ss_write) = ss_stream.into_split();

    let salt_len = cipher.salt_len();
    let mut client_salt = vec![0u8; salt_len];
    rand::rng().fill_bytes(&mut client_salt);

    let mut enc = AeadStreamCrypto::new(cipher, master_key, &client_salt)?;

    // Coalesce initial client bytes (e.g. TLS ClientHello or HTTP request) with the Shadowsocks header
    // to save a round-trip and comply cleanly with SIP022.
    let mut initial_buf = vec![0u8; 8192];
    let initial_len = match timeout(Duration::from_millis(30), client_read.read(&mut initial_buf)).await
    {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(AppError::Ssh(format!("Client initial read error: {e}"))),
        Err(_) => 0,
    };

    if cipher.is_2022() {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let eih_bytes = build_ss2022_eih(cipher, &key_material.ss2022_chain, &client_salt)?;
        let padding_len: u16 = 16;
        let mut var_header =
            Vec::with_capacity(target_addr_header.len() + 2 + padding_len as usize + initial_len);
        var_header.extend_from_slice(&target_addr_header);
        var_header.extend_from_slice(&padding_len.to_be_bytes());
        let mut pad = vec![0u8; padding_len as usize];
        rand::rng().fill_bytes(&mut pad);
        var_header.extend_from_slice(&pad);
        var_header.extend_from_slice(&initial_buf[..initial_len]);

        let mut fixed_header = [0u8; 11];
        fixed_header[0] = 0u8; // HeaderTypeClientStream
        fixed_header[1..9].copy_from_slice(&now_secs.to_be_bytes());
        fixed_header[9..11].copy_from_slice(&(var_header.len() as u16).to_be_bytes());

        let enc_fixed = enc.seal_raw(&fixed_header)?;
        let enc_var = enc.seal_raw(&var_header)?;

        let mut first_packet = Vec::with_capacity(
            client_salt.len() + eih_bytes.len() + enc_fixed.len() + enc_var.len(),
        );
        first_packet.extend_from_slice(&client_salt);
        first_packet.extend_from_slice(&eih_bytes);
        first_packet.extend_from_slice(&enc_fixed);
        first_packet.extend_from_slice(&enc_var);
        ss_write
            .write_all(&first_packet)
            .await
            .map_err(|e| AppError::Ssh(format!("SS-2022 header write failed: {e}")))?;
    } else {
        // Classic Shadowsocks v1 AEAD: salt + first chunk([ATYP][ADDR][PORT] + initial_payload)
        ss_write
            .write_all(&client_salt)
            .await
            .map_err(|e| AppError::Ssh(format!("SS salt write failed: {e}")))?;
        let mut first_payload = Vec::with_capacity(target_addr_header.len() + initial_len);
        first_payload.extend_from_slice(&target_addr_header);
        first_payload.extend_from_slice(&initial_buf[..initial_len]);
        enc.write_chunk(&mut ss_write, &first_payload).await?;
    }

    let mk_for_read = master_key.to_vec();
    let req_salt_for_read = client_salt;

    let c2s = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = client_read
                .read(&mut buf)
                .await
                .map_err(|e| AppError::Ssh(format!("Local client read error: {e}")))?;
            if n == 0 {
                let _ = ss_write.shutdown().await;
                break;
            }
            enc.write_chunk(&mut ss_write, &buf[..n]).await?;
        }
        Ok::<(), AppError>(())
    };

    let s2c = async move {
        let mut server_salt = vec![0u8; salt_len];
        if !read_exact_or_eof(&mut ss_read, &mut server_salt).await? {
            let _ = client_write.shutdown().await;
            return Err(AppError::Ssh(
                "Shadowsocks server closed connection before response handshake (check cipher, password/EIH keys, or upstream reachability)"
                    .to_string(),
            ));
        }
        let mut dec = AeadStreamCrypto::new(cipher, &mk_for_read, &server_salt)?;

        if cipher.is_2022() {
            // Fixed-length response header: type(1) + timestamp(8) + request_salt(salt_len) + length(2) + tag(16)
            let fixed_plain_len = 1 + 8 + salt_len + 2;
            let mut enc_fixed = vec![0u8; fixed_plain_len + AEAD_TAG_LEN];
            ss_read
                .read_exact(&mut enc_fixed)
                .await
                .map_err(|e| AppError::Ssh(format!("SS-2022 response header read: {e}")))?;
            let fixed_plain = dec.open_raw(&enc_fixed)?;
            if fixed_plain.len() != fixed_plain_len || fixed_plain[0] != 1u8 {
                return Err(AppError::Ssh(
                    "Invalid SS-2022 server response header type".to_string(),
                ));
            }
            let echoed_salt = &fixed_plain[9..9 + salt_len];
            if echoed_salt != req_salt_for_read.as_slice() {
                return Err(AppError::Ssh(
                    "SS-2022 server response request_salt mismatch".to_string(),
                ));
            }
            let first_len = u16::from_be_bytes([
                fixed_plain[9 + salt_len],
                fixed_plain[10 + salt_len],
            ]) as usize;
            if first_len > 0 {
                let mut enc_first = vec![0u8; first_len + AEAD_TAG_LEN];
                ss_read
                    .read_exact(&mut enc_first)
                    .await
                    .map_err(|e| AppError::Ssh(format!("SS-2022 initial payload read: {e}")))?;
                let first_plain = dec.open_raw(&enc_first)?;
                client_write
                    .write_all(&first_plain)
                    .await
                    .map_err(|e| AppError::Ssh(format!("Local client write error: {e}")))?;
            }
        }

        while let Some(plain) = dec.read_chunk(&mut ss_read).await? {
            client_write
                .write_all(&plain)
                .await
                .map_err(|e| AppError::Ssh(format!("Local client write error: {e}")))?;
        }
        let _ = client_write.shutdown().await;
        Ok::<(), AppError>(())
    };

    let (r1, r2) = tokio::join!(c2s, s2c);
    r1.and(r2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sip002_legacy_and_2022_ss_uris() {
        // SIP002 base64 userinfo
        let ui = URL_SAFE_NO_PAD.encode("aes-256-gcm:MyS3cret@Pass");
        let sip002 = format!("ss://{ui}@198.51.100.10:8388#Tokyo%20Node%2001");
        let parsed = parse_ss_uri(&sip002).unwrap();
        assert_eq!(parsed.method, SsCipher::Aes256Gcm);
        assert_eq!(parsed.password.as_str(), "MyS3cret@Pass");
        assert_eq!(parsed.host, "198.51.100.10");
        assert_eq!(parsed.port, 8388);
        assert_eq!(parsed.name.as_deref(), Some("Tokyo Node 01"));
        let masked = mask_ss_uri(&sip002);
        assert!(!masked.contains("MyS3cret"));
        assert_eq!(masked, "ss://aes-256-gcm:***@198.51.100.10:8388#Tokyo Node 01");

        // Legacy full-base64
        let leg_body = STANDARD.encode("chacha20-ietf-poly1305:p@ss:word@ss.example.com:443");
        let legacy = format!("ss://{leg_body}#SG-Edge");
        let p2 = parse_ss_uri(&legacy).unwrap();
        assert_eq!(p2.method, SsCipher::ChaCha20IetfPoly1305);
        assert_eq!(p2.password.as_str(), "p@ss:word");
        assert_eq!(p2.host, "ss.example.com");
        assert_eq!(p2.port, 443);
        assert_eq!(p2.name.as_deref(), Some("SG-Edge"));

        // Shadowsocks-2022 single PSK
        let psk = STANDARD.encode([0x42u8; 16]);
        let ui22 = URL_SAFE_NO_PAD.encode(format!("2022-blake3-aes-128-gcm:{psk}"));
        let uri22 = format!("ss://{ui22}@[2001:db8::1]:9443#IPv6-2022");
        let p3 = parse_ss_uri(&uri22).unwrap();
        assert_eq!(p3.method, SsCipher::Blake3Aes128Gcm2022);
        assert_eq!(p3.host, "2001:db8::1");
        assert_eq!(p3.port, 9443);

        // Shadowsocks-2022 multi-user EIH (iPSK:uPSK)
        let ipsk = STANDARD.encode([0x11u8; 32]);
        let upsk = STANDARD.encode([0x22u8; 32]);
        let uri_eih = format!("ss://2022-blake3-aes-256-gcm:{ipsk}:{upsk}@example.com:33193#EIH-Node");
        let p4 = parse_ss_uri(&uri_eih).unwrap();
        assert_eq!(p4.method, SsCipher::Blake3Aes256Gcm2022);
        let km = p4.derive_key_material().unwrap();
        assert_eq!(km.ss2022_chain.len(), 2);
        assert_eq!(km.session_key.as_slice(), &[0x22u8; 32]);
        let eih = build_ss2022_eih(p4.method, &km.ss2022_chain, &[0x99u8; 32]).unwrap();
        assert_eq!(eih.len(), 16);
    }

    #[test]
    fn parses_base64_sip008_and_clash_subscriptions() {
        let ui1 = URL_SAFE_NO_PAD.encode("aes-256-gcm:pass1");
        let ui2 = URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:pass2");
        let list = format!(
            "ss://{ui1}@1.1.1.1:8388#HK-1\nvmess://ignored\nss://{ui2}@2.2.2.2:9000#JP-2\n"
        );
        let b64 = STANDARD.encode(list.as_bytes());
        let sub = parse_ss_subscription_content(&b64).unwrap();
        assert_eq!(sub.format, "base64-ss-sub");
        assert_eq!(sub.nodes.len(), 2);
        assert_eq!(sub.skipped_non_ss, 1);
        assert!(sub.nodes.iter().all(|n| n.supported));

        // SIP008 JSON
        let sip008 = r#"{"version":1,"servers":[{"server":"3.3.3.3","server_port":8443,"password":"secret","method":"aes-128-gcm","remarks":"US-West"}]}"#;
        let sub2 = parse_ss_subscription_content(sip008).unwrap();
        assert_eq!(sub2.format, "sip008-json");
        assert_eq!(sub2.nodes.len(), 1);
        assert_eq!(sub2.nodes[0].name, "US-West");
        assert!(sub2.nodes[0].supported);

        // Clash YAML
        let clash = "proxies:\n  - { name: 'DE-SS', type: ss, server: 4.4.4.4, port: 443, cipher: aes-256-gcm, password: 'pw' }\n  - { name: 'Trojan', type: trojan, server: 5.5.5.5, port: 443, password: 'pw' }\n";
        let sub3 = parse_ss_subscription_content(clash).unwrap();
        assert_eq!(sub3.format, "clash-yaml-ss");
        assert_eq!(sub3.nodes.len(), 1);
        assert_eq!(sub3.skipped_non_ss, 1);
        assert_eq!(sub3.nodes[0].name, "DE-SS");
    }
}
