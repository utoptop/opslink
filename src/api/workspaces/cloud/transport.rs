//! Outbound transport has no user-controlled base URL, proxy, redirect or arbitrary verb.
use super::*;
use providers::{Operation, Rpc};
use reqwest::{Client, Method, Request, RequestBuilder, header::HeaderValue};
use ring::hmac;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use url::Url;

pub(super) const MAX_GATEWAY_RESPONSE_BYTES: usize = 32 * 1024;
const MAX_UPSTREAM_READ_BYTES: usize = 2 * 1024 * 1024;

pub(super) struct Live<'a> {
    pub st: &'a AppState,
    pub actor: &'a Actor,
    pub account: &'a Account,
    pub credentials: &'a Credential,
    pub lease: &'a str,
    pub calls: usize,
    pub client: Client,
}
pub(super) fn client() -> AppResult<Client> {
    let builder = Client::builder()
        .https_only(true)
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(9))
        .pool_max_idle_per_host(1);
    let builder = crate::security::proxy::apply_to_builder(
        builder,
        crate::security::proxy::ProxyScope::Cloud,
    )
    .map_err(|_| upstream())?;
    builder.build().map_err(|_| upstream())
}
impl Live<'_> {
    pub(super) async fn check(&self) -> AppResult<()> {
        if self.actor.session.is_some() {
            unlocked(self.st, self.actor).await?
        }
        let (who, a, l) = (
            self.actor.clone(),
            self.account.clone(),
            self.lease.to_owned(),
        );
        let cipher = self
            .st
            .db
            .with_conn(move |c| {
                store::check(c, &who, &a, &l)?;
                if who.session.is_some() {
                    return Ok(None);
                }
                let sealed: String = c.query_row(
                    "SELECT delegated FROM ws_cloud_accounts WHERE ws=? AND id=?",
                    params![a.ws, a.id],
                    |r| r.get(0),
                )?;
                Ok(Some(sealed))
            })
            .await?;
        if let Some(sealed) = cipher {
            // Detect removal or replacement of the service root while paging.
            self.account
                .service(self.st)
                .await?
                .decrypt(self.account.aad().as_bytes(), &sealed)
                .await
                .map_err(|_| AppError::VaultLocked)?;
        }
        Ok(())
    }
}
impl Rpc for Live<'_> {
    async fn call(&mut self, op: Operation) -> AppResult<Value> {
        for attempt in 0..2 {
            if self.calls >= 48 {
                return Err(shape());
            }
            if self.calls > 0 {
                tokio::time::sleep(Duration::from_millis(if attempt == 0 { 125 } else { 900 }))
                    .await
            }
            self.calls += 1;
            self.check().await?;
            let request = build(
                &self.client,
                self.credentials,
                &self.account.region,
                &op,
                Utc::now(),
                Uuid::new_v4().to_string(),
            )?;
            if op.writes() {
                return Err(denied());
            }
            let response = request.send().await.map_err(|_| upstream())?;
            let status = response.status();
            if attempt == 0
                && !matches!(op, Operation::Netcup(..))
                && (status.is_server_error() || status.as_u16() == 429)
                && response.headers().get("retry-after").is_none()
            {
                continue;
            }
            return decode_with_context(&op, response, self.credentials).await;
        }
        Err(upstream())
    }
}

pub(super) fn cloudflare_permission_hint(path: &str) -> Option<&'static str> {
    if path.contains("/dns_records") {
        Some("可能缺少 Zone:DNS:Read 权限")
    } else if path.contains("/r2/buckets") {
        Some("可能缺少 Workers R2 Storage:Read 权限或 Account ID 不匹配")
    } else if path.starts_with("/zones") {
        Some("可能缺少 Zone:Read 权限")
    } else if path.contains("/tokens/verify") {
        Some("Token 无效、已过期，或与 Account ID 类型不匹配")
    } else {
        None
    }
}

pub(super) fn extract_cloudflare_error(v: &Value, hint: Option<&str>) -> String {
    let first = v["errors"].as_array().and_then(|a| a.first());
    let code = first.and_then(|e| e["code"].as_i64());
    let msg = first
        .and_then(|e| e["message"].as_str())
        .map(crate::ai::redactor::redact_sensitive)
        .filter(|s| !s.trim().is_empty());
    let base = match (code, msg) {
        (Some(c), Some(m)) => format!("Cloudflare 错误 {c}: {m}"),
        (None, Some(m)) => format!("Cloudflare 错误: {m}"),
        _ => "Cloudflare API 请求被拒绝".into(),
    };
    let out = match hint {
        Some(h) => format!("{base}（{h}）"),
        None => base,
    };
    out.chars().take(240).collect()
}

fn sanitize_upstream_error(
    status: u16,
    op: Option<&Operation>,
    body: &[u8],
    credentials: Option<&Credential>,
) -> String {
    let cf_hint = match op {
        Some(Operation::Cloudflare(p) | Operation::DnsCreate(p, _) | Operation::DnsUpdate(p, _) | Operation::DnsDelete(p)) => {
            cloudflare_permission_hint(p)
        }
        _ => None,
    };
    let detail = if let Ok(v) = serde_json::from_slice::<Value>(body) {
        if v.get("errors").and_then(Value::as_array).is_some_and(|a| !a.is_empty()) {
            format!("HTTP {status} · {}", extract_cloudflare_error(&v, cf_hint))
        } else if let Some(err) = v.get("Response").and_then(|r| r.get("Error")) {
            let code = err["Code"].as_str().unwrap_or("Error");
            let msg = err["Message"].as_str().unwrap_or("");
            format!("HTTP {status} · Tencent {code}: {msg}")
        } else if let Some(code) = v.get("Code").and_then(Value::as_str) {
            let msg = v.get("Message").and_then(Value::as_str).unwrap_or("");
            format!("HTTP {status} · Aliyun {code}: {msg}")
        } else if let Some(msg) = v
            .get("longmessage")
            .or_else(|| v.get("shortmessage"))
            .or_else(|| v.get("message"))
            .and_then(Value::as_str)
        {
            format!("HTTP {status} · {msg}")
        } else if let Some(h) = cf_hint {
            format!("HTTP {status} · Cloudflare 请求失败（{h}）")
        } else {
            format!("Cloud API HTTP {status} 请求失败，请检查凭据、区域与权限")
        }
    } else if let Some(h) = cf_hint {
        format!("HTTP {status} · Cloudflare 请求失败（{h}）")
    } else {
        format!("Cloud API HTTP {status} 请求失败，请检查凭据、区域与权限")
    };
    let clean = crate::ai::redactor::redact_sensitive(&detail)
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>();
    if credentials.is_some_and(|c| c.contains(&clean)) {
        return format!("Cloud API HTTP {status} 请求失败，请检查凭据、区域与权限");
    }
    clean.chars().take(240).collect()
}

pub(super) async fn decode_with_context(
    op: &Operation,
    mut response: reqwest::Response,
    credentials: &Credential,
) -> AppResult<Value> {
    let status = response.status();
    if !status.is_success() {
        let mut err_buf = Zeroizing::new(Vec::new());
        while let Ok(Some(chunk)) = response.chunk().await {
            if err_buf.len() >= 8192 {
                break;
            }
            let take = (8192 - err_buf.len()).min(chunk.len());
            err_buf.extend_from_slice(&chunk[..take]);
        }
        let msg = sanitize_upstream_error(status.as_u16(), Some(op), &err_buf, Some(credentials));
        return Err(AppError::Upstream(msg));
    }
    decode(response).await
}

pub(super) struct CfTokenVerify {
    pub token_type: &'static str,
    pub token_id: Option<String>,
    pub status: String,
    pub endpoint: String,
    pub detail: String,
}

#[derive(Serialize)]
pub(super) struct CfPermCheck {
    pub checked: bool,
    pub readable: bool,
    pub detail: String,
}

#[derive(Serialize)]
pub(super) struct CfDetailedVerify {
    pub ok: bool,
    pub sync_ready: bool,
    pub token: Value,
    pub permissions: Value,
    pub summary: String,
}

pub(super) trait CfVerifyRpc {
    async fn get_verify(&mut self, path: &str, token: &str) -> AppResult<(u16, Value)>;
}

pub(super) struct LiveCfVerify {
    pub client: Client,
}

impl CfVerifyRpc for LiveCfVerify {
    async fn get_verify(&mut self, path: &str, token: &str) -> AppResult<(u16, Value)> {
        let url = format!("https://api.cloudflare.com/client/v4{path}");
        let mut response = self
            .client
            .get(url)
            .header("authorization", sensitive(&format!("Bearer {token}"))?)
            .send()
            .await
            .map_err(|_| AppError::Upstream("无法连接 Cloudflare API，请检查网络".into()))?;
        let status = response.status().as_u16();
        let mut data = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|_| upstream())? {
            if data.len().saturating_add(chunk.len()) > 65_536 {
                break;
            }
            data.extend_from_slice(&chunk);
        }
        let parsed = serde_json::from_slice(&data).unwrap_or(Value::Null);
        Ok((status, parsed))
    }
}

/// Auto-compatible Cloudflare token verification:
/// supports explicit User API Tokens (`/user/tokens/verify`) and
/// Account API Tokens (`/accounts/{account_id}/tokens/verify`, e.g. `cfat_...`).
/// Strictly preserves Token ID separately from Cloudflare Account ID.
pub(super) async fn verify_cloudflare_token_typed(
    token: &str,
    account_id: &str,
    requested_type: &str,
    rpc: &mut impl CfVerifyRpc,
) -> AppResult<CfTokenVerify> {
    let has_account_id =
        account_id.len() == 32 && account_id.bytes().all(|b| b.is_ascii_hexdigit());
    let looks_account_token = token.starts_with("cfat_");
    let mode = match requested_type {
        "user" => "user",
        "account" => "account",
        _ if looks_account_token => "account",
        _ => "auto",
    };
    if mode == "account" && !has_account_id {
        return Err(AppError::BadRequest(
            "账户级 Cloudflare Token（cfat_）需要填写 32 位十六进制 Cloudflare Account ID 以调用 /accounts/{account_id}/tokens/verify 校验".into(),
        ));
    }
    let mut candidates: Vec<(&'static str, String)> = Vec::new();
    match mode {
        "user" => {
            candidates.push(("user", "/user/tokens/verify".into()));
        }
        "account" => {
            candidates.push(("account", format!("/accounts/{account_id}/tokens/verify")));
        }
        _ => {
            candidates.push(("user", "/user/tokens/verify".into()));
            if has_account_id {
                candidates.push(("account", format!("/accounts/{account_id}/tokens/verify")));
            }
        }
    }
    let mut last_err = String::new();
    for (kind, path) in &candidates {
        let (http, body) = rpc.get_verify(path, token).await?;
        let token_status = body["result"]["status"].as_str().unwrap_or_default();
        let token_id = body["result"]["id"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 64 && !s.chars().any(char::is_control))
            .map(str::to_owned);
        if (200..300).contains(&http) && body["success"] == true {
            if has_account_id && token_id.as_deref() == Some(account_id) {
                return Err(AppError::BadRequest(
                    "检测到填写的 Account ID 与 verify 返回的 Token ID 相同，请填入 Cloudflare 官方 32 位 Account ID 而非 Token ID".into(),
                ));
            }
            if token_status == "active" {
                return Ok(CfTokenVerify {
                    token_type: kind,
                    token_id,
                    status: token_status.to_owned(),
                    endpoint: path.clone(),
                    detail: if *kind == "account" {
                        "账户级 Cloudflare Token 有效".into()
                    } else {
                        "用户级 Cloudflare Token 有效".into()
                    },
                });
            }
            return Err(AppError::Upstream(format!(
                "Cloudflare Token 状态异常：{token_status}"
            )));
        }
        last_err = format!(
            "HTTP {http} ({path}) · {}",
            extract_cloudflare_error(&body, None)
        );
    }
    Err(AppError::Upstream(if last_err.is_empty() {
        "Cloudflare Token 验证失败，请检查 Token 与 Account ID".into()
    } else {
        last_err.chars().take(240).collect()
    }))
}

#[cfg(test)]
pub(super) async fn verify_cloudflare_token(
    token: &str,
    account_id: &str,
    rpc: &mut impl CfVerifyRpc,
) -> AppResult<CfTokenVerify> {
    verify_cloudflare_token_typed(token, account_id, "", rpc).await
}

/// Two-part Cloudflare verification:
/// (1) Token validity (`token_id` strictly kept separate from `account_id`);
/// (2) Actual read-only resource permission probes (Zones / DNS / R2) to surface missing scopes upfront.
pub(super) async fn verify_cloudflare_detailed(
    token: &str,
    account_id: &str,
    requested_type: &str,
    check_r2: bool,
    rpc: &mut impl CfVerifyRpc,
) -> AppResult<CfDetailedVerify> {
    let tok = verify_cloudflare_token_typed(token, account_id, requested_type, rpc).await?;
    let has_account_id =
        account_id.len() == 32 && account_id.bytes().all(|b| b.is_ascii_hexdigit());

    // Probe 1: Zones read
    let zones_path = if has_account_id {
        format!("/zones?per_page=1&account.id={account_id}")
    } else {
        "/zones?per_page=1".into()
    };
    let (z_http, z_body) = rpc.get_verify(&zones_path, token).await?;
    let mut sample_zone: Option<String> = None;
    let mut zone_count: Option<u64> = None;
    let zones_perm = if (200..300).contains(&z_http) && z_body["success"] == true {
        let rows = z_body["result"].as_array();
        zone_count = z_body["result_info"]["total_count"]
            .as_u64()
            .or_else(|| rows.map(|a| a.len() as u64));
        sample_zone = rows
            .and_then(|a| a.first())
            .and_then(|z| z["id"].as_str())
            .filter(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_owned);
        CfPermCheck {
            checked: true,
            readable: true,
            detail: format!("Zone:Read 正常（可见 {} 个域名）", zone_count.unwrap_or(0)),
        }
    } else {
        CfPermCheck {
            checked: true,
            readable: false,
            detail: format!(
                "HTTP {z_http} · {}",
                extract_cloudflare_error(&z_body, cloudflare_permission_hint(&zones_path))
            ),
        }
    };

    // Probe 2: DNS records read (if a zone is visible)
    let dns_perm = if let Some(ref zid) = sample_zone {
        let dns_path = format!("/zones/{zid}/dns_records?per_page=1");
        let (d_http, d_body) = rpc.get_verify(&dns_path, token).await?;
        if (200..300).contains(&d_http) && d_body["success"] == true {
            CfPermCheck {
                checked: true,
                readable: true,
                detail: "Zone:DNS:Read 正常".into(),
            }
        } else {
            CfPermCheck {
                checked: true,
                readable: false,
                detail: format!(
                    "HTTP {d_http} · {}",
                    extract_cloudflare_error(&d_body, cloudflare_permission_hint(&dns_path))
                ),
            }
        }
    } else {
        CfPermCheck {
            checked: false,
            readable: false,
            detail: if zones_perm.readable {
                "当前无可见域名，已跳过 DNS 权限探测".into()
            } else {
                "Zones 读取失败，未执行 DNS 权限探测".into()
            },
        }
    };

    // Probe 3: R2 buckets read (when Account ID is set and either check_r2 or account-scoped)
    let r2_perm = if has_account_id && check_r2 {
        let r2_path = format!("/accounts/{account_id}/r2/buckets?per_page=1");
        let (r_http, r_body) = rpc.get_verify(&r2_path, token).await?;
        if (200..300).contains(&r_http) && r_body["success"] == true {
            CfPermCheck {
                checked: true,
                readable: true,
                detail: "Workers R2 Storage:Read 正常".into(),
            }
        } else {
            CfPermCheck {
                checked: true,
                readable: false,
                detail: format!(
                    "HTTP {r_http} · {}",
                    extract_cloudflare_error(&r_body, cloudflare_permission_hint(&r2_path))
                ),
            }
        }
    } else {
        CfPermCheck {
            checked: false,
            readable: false,
            detail: if !check_r2 {
                "未启用 R2 同步，未探测 R2 权限".into()
            } else {
                "未配置 32 位 Cloudflare Account ID，无法探测 R2 权限".into()
            },
        }
    };

    let sync_ready =
        zones_perm.readable && (!dns_perm.checked || dns_perm.readable) && (!check_r2 || r2_perm.readable);
    let mut missing = Vec::new();
    if !zones_perm.readable {
        missing.push("Zone:Read");
    }
    if dns_perm.checked && !dns_perm.readable {
        missing.push("Zone:DNS:Read");
    }
    if check_r2 && !r2_perm.readable {
        missing.push("Workers R2 Storage:Read");
    }
    let summary = if sync_ready {
        format!("{}；资源访问权限检查通过", tok.detail)
    } else {
        format!(
            "{}，但资源权限不足（{}），同步可能失败",
            tok.detail,
            missing.join(" / ")
        )
    };

    Ok(CfDetailedVerify {
        ok: true,
        sync_ready,
        token: json!({
            "valid": true,
            "token_type": tok.token_type,
            "token_id": tok.token_id,
            "status": tok.status,
            "endpoint": tok.endpoint,
            "detail": tok.detail,
        }),
        permissions: json!({
            "zones": {
                "checked": zones_perm.checked,
                "readable": zones_perm.readable,
                "zone_count": zone_count,
                "detail": zones_perm.detail,
            },
            "dns": dns_perm,
            "r2": r2_perm,
        }),
        summary,
    })
}

pub(super) async fn decode(mut response: reqwest::Response) -> AppResult<Value> {
    if !response.status().is_success() {
        return Err(upstream());
    }
    const LIMIT: usize = 2 * 1024 * 1024;
    if response.content_length().is_some_and(|n| n > LIMIT as u64) {
        return Err(shape());
    }
    let mut data = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| upstream())? {
        if data.len().saturating_add(chunk.len()) > LIMIT {
            return Err(shape());
        }
        data.extend_from_slice(&chunk);
    }
    if data.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&data).map_err(|_| shape())
}

fn sensitive(v: &str) -> AppResult<HeaderValue> {
    let mut h = HeaderValue::from_str(v).map_err(|_| bad())?;
    h.set_sensitive(true);
    Ok(h)
}
fn sha(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}
fn mac(key: &[u8], s: &str) -> Zeroizing<Vec<u8>> {
    let h = hmac::Key::new(hmac::HMAC_SHA256, key);
    Zeroizing::new(hmac::sign(&h, s.as_bytes()).as_ref().to_owned())
}
fn encode(v: &str) -> String {
    url::form_urlencoded::byte_serialize(v.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
        .replace('*', "%2A")
        .replace("%7E", "~")
}
pub(super) fn build(
    client: &Client,
    c: &Credential,
    region: &str,
    op: &Operation,
    now: chrono::DateTime<Utc>,
    nonce: String,
) -> AppResult<RequestBuilder> {
    match op {
        Operation::Cloudflare(path) => Ok(client
            .get(format!("https://api.cloudflare.com/client/v4{path}"))
            .header("authorization", sensitive(&format!("Bearer {}", c.token))?)),
        Operation::DnsCreate(path, body) | Operation::DnsUpdate(path, body) => {
            let url = format!("https://api.cloudflare.com/client/v4{path}");
            let req = if matches!(op, Operation::DnsCreate(..)) {
                client.post(url)
            } else {
                client.patch(url)
            };
            Ok(req
                .header("authorization", sensitive(&format!("Bearer {}", c.token))?)
                .json(body))
        }
        Operation::DnsDelete(path) => Ok(client
            .delete(format!("https://api.cloudflare.com/client/v4{path}"))
            .header("authorization", sensitive(&format!("Bearer {}", c.token))?)),
        Operation::Scp(path) => Ok(client
            .get(format!(
                "https://www.servercontrolpanel.de/scp-core/api/v1{path}"
            ))
            .header("accept", "application/json")
            .header("authorization", sensitive(&format!("Bearer {}", c.token))?)),
        Operation::ScpPower(id, on) => Ok(client
            .patch(format!(
                "https://www.servercontrolpanel.de/scp-core/api/v1/servers/{id}"
            ))
            .header("accept", "application/json")
            .header("content-type", "application/merge-patch+json")
            .header("authorization", sensitive(&format!("Bearer {}", c.token))?)
            .body(json!({"state":if *on{"ON"}else{"OFF"}}).to_string())),
        Operation::Netcup(action, token) => {
            let mut args = json!({"apikey":c.key,"customernumber":c.customer});
            if let Some(t) = token {
                args["apisessionid"] = json!(t.as_str());
                if *action == "infoDnsRecords" {
                    args["domainname"] = json!(region)
                }
            } else {
                args["apipassword"] = json!(c.secret)
            }
            Ok(client
                .post("https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON")
                .json(&json!({"action":action,"param":args})))
        }
        Operation::Alibaba(action, args) => {
            let host = format!("ecs.{region}.aliyuncs.com");
            let mut query = BTreeMap::from([("RegionId".to_owned(), region.to_owned())]);
            for (key, value) in args {
                query.insert((*key).to_owned(), value.clone());
            }
            let method = if op.writes() {
                Method::POST
            } else {
                Method::GET
            };
            sign_aliyun(
                client,
                c,
                &host,
                "/",
                method,
                action,
                "2014-05-26",
                &query,
                "",
                None,
                now,
                &nonce,
            )
        }
        Operation::Tencent(service, action, data) => {
            let host = format!("{service}.tencentcloudapi.com");
            let version = if *service == "billing" {
                "2018-07-09"
            } else {
                "2017-03-12"
            };
            let tc_region = (*service != "billing").then_some(region);
            sign_tencent(
                client,
                c,
                &host,
                service,
                action,
                version,
                tc_region,
                &data.to_string(),
                now,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn sign_aliyun(
    client: &Client,
    c: &Credential,
    host: &str,
    path: &str,
    method: Method,
    action: &str,
    version: &str,
    query_map: &BTreeMap<String, String>,
    body: &str,
    content_type: Option<&str>,
    now: chrono::DateTime<Utc>,
    nonce: &str,
) -> AppResult<RequestBuilder> {
    let query = query_map
        .iter()
        .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let date = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let hash = sha(body);
    let mut headers = BTreeMap::from([
        ("host", host),
        ("x-acs-action", action),
        ("x-acs-content-sha256", hash.as_str()),
        ("x-acs-date", date.as_str()),
        ("x-acs-signature-nonce", nonce),
        ("x-acs-version", version),
    ]);
    if let Some(ct) = content_type {
        headers.insert("content-type", ct);
    }
    if !c.token.is_empty() {
        headers.insert("x-acs-security-token", &c.token);
    }
    let names = headers.keys().copied().collect::<Vec<_>>().join(";");
    let mut lines = Zeroizing::new(String::new());
    let url = if query.is_empty() {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}{path}?{query}")
    };
    let mut req = client.request(method.clone(), url);
    for (k, v) in headers {
        lines.push_str(k);
        lines.push(':');
        lines.push_str(v);
        lines.push('\n');
        req = req.header(k, sensitive(v)?);
    }
    let canonical = Zeroizing::new(format!(
        "{method}\n{path}\n{query}\n{}\n{names}\n{hash}",
        lines.as_str()
    ));
    let signature = hex::encode(&*mac(
        c.secret.as_bytes(),
        &format!("ACS3-HMAC-SHA256\n{}", sha(&canonical)),
    ));
    let auth = format!(
        "ACS3-HMAC-SHA256 Credential={},SignedHeaders={names},Signature={signature}",
        c.key
    );
    req = req.header("authorization", sensitive(&auth)?);
    if !body.is_empty() {
        req = req.body(body.to_owned());
    }
    Ok(req)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn sign_tencent(
    client: &Client,
    c: &Credential,
    host: &str,
    service: &str,
    action: &str,
    version: &str,
    region: Option<&str>,
    body: &str,
    now: chrono::DateTime<Utc>,
) -> AppResult<RequestBuilder> {
    let content_type = "application/json; charset=utf-8";
    let signed = "content-type;host;x-tc-action";
    let canonical = format!(
        "POST\n/\n\ncontent-type:{content_type}\nhost:{host}\nx-tc-action:{}\n\n{signed}\n{}",
        action.to_ascii_lowercase(),
        sha(body)
    );
    let date = now.format("%Y-%m-%d").to_string();
    let ts = now.timestamp().to_string();
    let scope = format!("{date}/{service}/tc3_request");
    let string_to_sign = format!("TC3-HMAC-SHA256\n{ts}\n{scope}\n{}", sha(&canonical));
    let k = Zeroizing::new(format!("TC3{}", c.secret));
    let day = mac(k.as_bytes(), &date);
    let service_key = mac(&day, service);
    let signing = mac(&service_key, "tc3_request");
    let signature = hex::encode(&*mac(&signing, &string_to_sign));
    let auth = format!(
        "TC3-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
        c.key
    );
    let mut req = client
        .post(format!("https://{host}/"))
        .header("content-type", content_type)
        .header("host", host)
        .header("x-tc-action", action)
        .header("x-tc-timestamp", ts)
        .header("x-tc-version", version)
        .header("authorization", sensitive(&auth)?)
        .body(body.to_owned());
    if let Some(region) = region.filter(|r| !r.is_empty()) {
        req = req.header("x-tc-region", region);
    }
    if !c.token.is_empty() {
        req = req.header("x-tc-token", sensitive(&c.token)?);
    }
    Ok(req)
}

#[derive(Clone, Debug)]
pub(super) enum GenericSpec {
    Cloudflare {
        method: Method,
        path: String,
        query: Vec<(String, String)>,
        body: Option<Value>,
    },
    Aliyun {
        host: String,
        path: String,
        method: Method,
        action: String,
        version: String,
        query: BTreeMap<String, String>,
        body: Option<Value>,
        is_roa: bool,
    },
    Tencent {
        host: String,
        service: String,
        action: String,
        version: String,
        region: Option<String>,
        body: Value,
    },
    NetcupScp {
        method: Method,
        path: String,
        query: Vec<(String, String)>,
        body: Option<Value>,
    },
    NetcupCcp {
        action: String,
        param: serde_json::Map<String, Value>,
    },
}

pub(super) fn verify_endpoint(spec: &GenericSpec, url: &Url) -> AppResult<()> {
    if url.scheme() != "https"
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(bad());
    }
    let Some(host) = url.host_str() else {
        return Err(bad());
    };
    let ok = match spec {
        GenericSpec::Cloudflare { .. } => {
            host == "api.cloudflare.com"
                && (url.path() == "/client/v4" || url.path().starts_with("/client/v4/"))
        }
        GenericSpec::Aliyun { .. } => {
            host.ends_with(".aliyuncs.com") && host.len() > ".aliyuncs.com".len()
        }
        GenericSpec::Tencent { .. } => {
            host.ends_with(".tencentcloudapi.com")
                && host.len() > ".tencentcloudapi.com".len()
                && url.path() == "/"
        }
        GenericSpec::NetcupScp { .. } => {
            host == "www.servercontrolpanel.de"
                && (url.path() == "/scp-core/api/v1"
                    || url.path().starts_with("/scp-core/api/v1/"))
        }
        GenericSpec::NetcupCcp { .. } => {
            host == "ccp.netcup.net" && url.path() == "/run/webservice/servers/endpoint.php"
        }
    };
    if ok { Ok(()) } else { Err(bad()) }
}

pub(super) fn build_generic_request(
    client: &Client,
    c: &Credential,
    spec: &GenericSpec,
    now: chrono::DateTime<Utc>,
    nonce: &str,
) -> AppResult<Request> {
    let builder = match spec {
        GenericSpec::Cloudflare {
            method,
            path,
            query,
            body,
        } => {
            let mut url = Url::parse(&format!("https://api.cloudflare.com/client/v4{path}"))
                .map_err(|_| bad())?;
            if !query.is_empty() {
                let mut pairs = url.query_pairs_mut();
                for (k, v) in query {
                    pairs.append_pair(k, v);
                }
            }
            verify_endpoint(spec, &url)?;
            let mut req = client
                .request(method.clone(), url)
                .header("authorization", sensitive(&format!("Bearer {}", c.token))?);
            if let Some(body) = body {
                req = req.json(body);
            }
            req
        }
        GenericSpec::NetcupScp {
            method,
            path,
            query,
            body,
        } => {
            let mut url =
                Url::parse(&format!("https://www.servercontrolpanel.de/scp-core/api/v1{path}"))
                    .map_err(|_| bad())?;
            if !query.is_empty() {
                let mut pairs = url.query_pairs_mut();
                for (k, v) in query {
                    pairs.append_pair(k, v);
                }
            }
            verify_endpoint(spec, &url)?;
            let mut req = client
                .request(method.clone(), url)
                .header("accept", "application/json")
                .header("authorization", sensitive(&format!("Bearer {}", c.token))?);
            if let Some(body) = body {
                if *method == Method::PATCH {
                    req = req
                        .header("content-type", "application/merge-patch+json")
                        .body(body.to_string());
                } else {
                    req = req.json(body);
                }
            }
            req
        }
        GenericSpec::Aliyun {
            host,
            path,
            method,
            action,
            version,
            query,
            body,
            is_roa,
        } => {
            let (body_str, content_type) = match body {
                Some(v) if *is_roa => (v.to_string(), Some("application/json; charset=utf-8")),
                Some(Value::Object(map)) if !map.is_empty() => {
                    let mut pairs = BTreeMap::new();
                    for (k, v) in map {
                        if let Some(s) = scalar_or_json(v) {
                            pairs.insert(k.clone(), s);
                        }
                    }
                    let encoded = pairs
                        .iter()
                        .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
                        .collect::<Vec<_>>()
                        .join("&");
                    (
                        encoded,
                        Some("application/x-www-form-urlencoded; charset=utf-8"),
                    )
                }
                _ => (String::new(), None),
            };
            sign_aliyun(
                client,
                c,
                host,
                path,
                method.clone(),
                action,
                version,
                query,
                &body_str,
                content_type,
                now,
                nonce,
            )?
        }
        GenericSpec::Tencent {
            host,
            service,
            action,
            version,
            region,
            body,
        } => sign_tencent(
            client,
            c,
            host,
            service,
            action,
            version,
            region.as_deref(),
            &body.to_string(),
            now,
        )?,
        GenericSpec::NetcupCcp { .. } => return Err(bad()),
    };
    let req = builder.build().map_err(|_| bad())?;
    verify_endpoint(spec, req.url())?;
    Ok(req)
}

pub(super) fn scalar_or_json(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Array(_) | Value::Object(_) => Some(v.to_string()),
    }
}

pub(super) fn is_sensitive_key(k: &str) -> bool {
    let lower = k.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "nexttoken"
            | "next_token"
            | "pagetoken"
            | "page_token"
            | "continuation_token"
            | "cursor"
    ) {
        return false;
    }
    matches!(
        lower.as_str(),
        "key"
            | "token"
            | "secret"
            | "password"
            | "passwd"
            | "pwd"
            | "authorization"
            | "cookie"
            | "set-cookie"
            | "passphrase"
            | "apikey"
            | "api_key"
            | "apipassword"
            | "apisessionid"
            | "credential"
            | "credentials"
            | "private_key"
            | "privatekey"
            | "secret_key"
            | "secretkey"
            | "secret_id"
            | "secretid"
            | "access_key"
            | "accesskey"
            | "access_key_id"
            | "access_key_secret"
            | "security_token"
            | "session_token"
            | "access_token"
            | "refresh_token"
            | "auth_token"
            | "client_secret"
            | "signing_key"
            | "encryption_key"
            | "master_key"
            | "x-auth-key"
            | "x-api-key"
            | "x-tc-token"
            | "x-acs-security-token"
    ) || [
        "password",
        "passwd",
        "secret",
        "private_key",
        "api_key",
        "apikey",
        "apisessionid",
        "access_token",
        "refresh_token",
        "auth_token",
        "security_token",
        "session_token",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub(in crate::api) fn redact_json(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    *v = Value::String("[REDACTED]".into());
                } else {
                    redact_json(v);
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                redact_json(item);
            }
        }
        Value::String(s) => {
            let clean = crate::ai::redactor::redact_sensitive(s);
            if clean != *s {
                *s = clean;
            }
        }
        _ => {}
    }
}

fn scrub_secrets(mut text: String, cred: &Credential, extra_secrets: &[&str]) -> String {
    for secret in [&cred.key, &cred.secret, &cred.token]
        .into_iter()
        .map(String::as_str)
        .chain(extra_secrets.iter().copied())
    {
        if secret.len() >= 6 && text.contains(secret) {
            text = text.replace(secret, "[REDACTED]");
        }
    }
    text
}

pub(super) struct BoundedResponse {
    pub http_status: u16,
    pub body: Value,
    pub truncated: bool,
    pub original_bytes: usize,
    pub returned_bytes: Option<usize>,
    pub truncation_notice: Option<String>,
}

pub(super) fn format_bounded_response(
    http_status: u16,
    raw: &[u8],
    total_bytes: usize,
    cred: &Credential,
    extra_secrets: &[&str],
) -> BoundedResponse {
    if raw.is_empty() && total_bytes == 0 {
        return BoundedResponse {
            http_status,
            body: Value::Null,
            truncated: false,
            original_bytes: 0,
            returned_bytes: None,
            truncation_notice: None,
        };
    }
    if total_bytes <= MAX_GATEWAY_RESPONSE_BYTES && raw.len() <= MAX_GATEWAY_RESPONSE_BYTES {
        let scrubbed = scrub_secrets(
            String::from_utf8_lossy(raw).into_owned(),
            cred,
            extra_secrets,
        );
        if let Ok(mut parsed) = serde_json::from_str::<Value>(&scrubbed) {
            redact_json(&mut parsed);
            let encoded = parsed.to_string();
            if encoded.len() <= MAX_GATEWAY_RESPONSE_BYTES {
                return BoundedResponse {
                    http_status,
                    body: parsed,
                    truncated: false,
                    original_bytes: total_bytes,
                    returned_bytes: None,
                    truncation_notice: None,
                };
            }
            let end = encoded.floor_char_boundary(MAX_GATEWAY_RESPONSE_BYTES);
            let prefix = encoded[..end].to_owned();
            let returned = prefix.len();
            return BoundedResponse {
                http_status,
                body: Value::String(prefix),
                truncated: true,
                original_bytes: total_bytes,
                returned_bytes: Some(returned),
                truncation_notice: Some(format!(
                    "Response body exceeded 32 KiB (original_bytes: {total_bytes}) and was truncated to {returned} bytes. Narrow query or pagination parameters."
                )),
            };
        }
        let redacted = crate::ai::redactor::redact_sensitive(&scrubbed);
        if redacted.len() <= MAX_GATEWAY_RESPONSE_BYTES {
            return BoundedResponse {
                http_status,
                body: Value::String(redacted),
                truncated: false,
                original_bytes: total_bytes,
                returned_bytes: None,
                truncation_notice: None,
            };
        }
        let end = redacted.floor_char_boundary(MAX_GATEWAY_RESPONSE_BYTES);
        let prefix = redacted[..end].to_owned();
        let returned = prefix.len();
        return BoundedResponse {
            http_status,
            body: Value::String(prefix),
            truncated: true,
            original_bytes: total_bytes,
            returned_bytes: Some(returned),
            truncation_notice: Some(format!(
                "Response body exceeded 32 KiB (original_bytes: {total_bytes}) and was truncated to {returned} bytes. Narrow query or pagination parameters."
            )),
        };
    }

    // Over 32 KiB: process a bounded 64 KiB prefix window so redaction stays exact and O(1).
    let window_len = raw.len().min(MAX_GATEWAY_RESPONSE_BYTES * 2);
    let window = String::from_utf8_lossy(&raw[..window_len]).into_owned();
    let scrubbed = scrub_secrets(window, cred, extra_secrets);
    let redacted = crate::ai::redactor::redact_sensitive(&scrubbed);
    let end = redacted.floor_char_boundary(MAX_GATEWAY_RESPONSE_BYTES);
    let prefix = redacted[..end].to_owned();
    let returned = prefix.len();
    BoundedResponse {
        http_status,
        body: Value::String(prefix),
        truncated: true,
        original_bytes: total_bytes,
        returned_bytes: Some(returned),
        truncation_notice: Some(format!(
            "Response body exceeded 32 KiB (original_bytes: {total_bytes}) and was truncated to {returned} bytes. Narrow query or pagination parameters."
        )),
    }
}

async fn read_bounded(
    mut response: reqwest::Response,
    cred: &Credential,
    extra_secrets: &[&str],
) -> AppResult<BoundedResponse> {
    let status = response.status().as_u16();
    let hinted = response.content_length().and_then(|n| usize::try_from(n).ok());
    let mut raw = Zeroizing::new(Vec::new());
    let mut total_bytes: usize = 0;
    const CAPTURE_LIMIT: usize = MAX_GATEWAY_RESPONSE_BYTES * 2;
    while let Some(chunk) = response.chunk().await.map_err(|_| upstream())? {
        total_bytes = total_bytes.saturating_add(chunk.len());
        if raw.len() < CAPTURE_LIMIT {
            let take = chunk.len().min(CAPTURE_LIMIT - raw.len());
            raw.extend_from_slice(&chunk[..take]);
        }
        if total_bytes >= MAX_UPSTREAM_READ_BYTES {
            break;
        }
    }
    let original_bytes = hinted.map_or(total_bytes, |h| h.max(total_bytes));
    Ok(format_bounded_response(
        status,
        &raw,
        original_bytes,
        cred,
        extra_secrets,
    ))
}

pub(super) async fn execute_generic(
    c: &Credential,
    spec: &GenericSpec,
) -> AppResult<BoundedResponse> {
    let client = client()?;
    if let GenericSpec::NetcupCcp { action, param } = spec {
        let url = Url::parse("https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON")
            .map_err(|_| bad())?;
        verify_endpoint(spec, &url)?;
        let login_req = build(
            &client,
            c,
            "",
            &Operation::Netcup("login", None),
            Utc::now(),
            Uuid::new_v4().to_string(),
        )?;
        let login_res = login_req.send().await.map_err(|_| upstream())?;
        let mut login = decode(login_res).await?;
        if login["status"] != "success" {
            return Err(upstream());
        }
        let Value::String(token) = login["responsedata"]["apisessionid"].take() else {
            return Err(shape());
        };
        let token = Zeroizing::new(token);
        if token.is_empty() || token.len() > 512 {
            return Err(shape());
        }
        let mut payload_param = param.clone();
        payload_param.insert("apikey".into(), json!(c.key));
        payload_param.insert("customernumber".into(), json!(c.customer));
        payload_param.insert("apisessionid".into(), json!(token.as_str()));
        let call_result = client
            .post(url)
            .json(&json!({"action": action, "param": payload_param}))
            .send()
            .await
            .map_err(|_| upstream());
        let response = match call_result {
            Ok(resp) => read_bounded(resp, c, &[token.as_str()]).await,
            Err(e) => Err(e),
        };
        // Always close the Netcup CCP session even when the target action failed.
        if let Ok(logout_req) = build(
            &client,
            c,
            "",
            &Operation::Netcup("logout", Some(token.clone())),
            Utc::now(),
            Uuid::new_v4().to_string(),
        ) {
            let _ = logout_req.send().await;
        }
        return response;
    }
    let req = build_generic_request(&client, c, spec, Utc::now(), &Uuid::new_v4().to_string())?;
    let resp = client.execute(req).await.map_err(|_| upstream())?;
    read_bounded(resp, c, &[]).await
}
