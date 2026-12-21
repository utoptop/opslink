//! Outbound transport has no user-controlled base URL, proxy, redirect or arbitrary verb.
use super::*;
use providers::{Operation, Rpc};
use reqwest::{Client, RequestBuilder, header::HeaderValue};
use ring::hmac;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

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
    Client::builder()
        .https_only(true)
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(9))
        .pool_max_idle_per_host(1)
        .build()
        .map_err(|_| upstream())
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
            return decode(response).await;
        }
        Err(upstream())
    }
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
            let mut query = BTreeMap::from([("RegionId", region)]);
            for (key, value) in args {
                query.insert(*key, value);
            }
            let query = query
                .into_iter()
                .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            let date = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
            let hash = sha("");
            let mut headers = BTreeMap::from([
                ("host", host.as_str()),
                ("x-acs-action", *action),
                ("x-acs-content-sha256", hash.as_str()),
                ("x-acs-date", date.as_str()),
                ("x-acs-signature-nonce", nonce.as_str()),
                ("x-acs-version", "2014-05-26"),
            ]);
            if !c.token.is_empty() {
                headers.insert("x-acs-security-token", &c.token);
            }
            let names = headers.keys().copied().collect::<Vec<_>>().join(";");
            let mut lines = Zeroizing::new(String::new());
            let method = if op.writes() {
                reqwest::Method::POST
            } else {
                reqwest::Method::GET
            };
            let mut req = client.request(method.clone(), format!("https://{host}/?{query}"));
            for (k, v) in headers {
                lines.push_str(k);
                lines.push(':');
                lines.push_str(v);
                lines.push('\n');
                req = req.header(k, sensitive(v)?);
            }
            let canonical = Zeroizing::new(format!(
                "{method}\n/\n{query}\n{}\n{names}\n{hash}",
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
            Ok(req.header("authorization", sensitive(&auth)?))
        }
        Operation::Tencent(service, action, data) => {
            let host = format!("{service}.tencentcloudapi.com");
            let body = data.to_string();
            let content_type = "application/json; charset=utf-8";
            let signed = "content-type;host;x-tc-action";
            let canonical = format!(
                "POST\n/\n\ncontent-type:{content_type}\nhost:{host}\nx-tc-action:{}\n\n{signed}\n{}",
                action.to_ascii_lowercase(),
                sha(&body)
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
                .header("x-tc-action", *action)
                .header("x-tc-timestamp", ts)
                .header("authorization", sensitive(&auth)?)
                .body(body);
            if *service == "billing" {
                req = req.header("x-tc-version", "2018-07-09")
            } else {
                req = req
                    .header("x-tc-version", "2017-03-12")
                    .header("x-tc-region", region)
            }
            if !c.token.is_empty() {
                req = req.header("x-tc-token", sensitive(&c.token)?)
            }
            Ok(req)
        }
    }
}
