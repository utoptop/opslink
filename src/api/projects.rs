//! Vault-backed GitHub releases. Never pass an upstream credential or signed
//! download URL to the SSH server. Only the pinned release archive crosses SSH.
use crate::api::workspaces::integrations::{require_github_owner,require_key_github_binding};
use crate::{
    db::Database,
    error::{AppError, AppResult},
    security::auth::UnlockedAuth,
    ssh::SshPool,
    state::AppState,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    routing::{delete, get, post},
};
use reqwest::{Client, Response, redirect::Policy};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::time::timeout;
use uuid::Uuid;
use zeroize::Zeroizing;

mod github;
pub(super) mod checks;
pub(crate) use github::GithubState;
pub(crate) use github::overview as github_overview;
pub(crate) use github::sign_jwt as github_sign_jwt;
pub(crate) use github::forget_tokens as github_forget_tokens;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/projects", get(overview))
        .route("/projects/github/connect", post(github::connect))
        .route("/projects/github/callback", get(github::callback))
        .route("/projects/github/install", post(github::install))
        .route("/projects/github/branches", get(github::branches))
        .route("/projects/github/repos", get(github::repositories))
        .route("/projects/keys", post(save_key))
        .route("/projects/keys/{id}", delete(remove_key))
        .route("/projects/keys/{id}/verify", post(verify))
        .route("/projects/plan", post(plan))
        .route("/projects/{id}/start", post(start))
        .route("/projects/{id}/review", post(review))
        .layer(DefaultBodyLimit::max(16 * 1024))
}

fn bad(message: &str) -> AppError {
    AppError::BadRequest(message.into())
}
fn stale() -> AppError {
    AppError::Conflict("记录已变化或计划已失效，请刷新后重新预览".into())
}
fn network() -> AppError {
    AppError::Upstream("无法访问服务商，请检查服务器网络".into())
}
fn status(code: u16) -> AppError {
    AppError::Upstream(format!(
        "服务商 HTTP {code} · 检查仓库、路径、分支、令牌权限和请求限额"
    ))
}

fn history(c: &Connection, user: &str) -> AppResult<Value> {
    let mut keys = crate::api::client_api::github::list_accounts_conn(c)?;
    keys.retain(|v| v["id"].as_str().is_some_and(|id| require_github_owner(c,id,user).is_ok()));
    for entry in &mut keys {
        entry["kind"] = json!("github");
        entry["oauth"] = json!(entry["auth_kind"] == "oauth");
        entry["app"] = json!(entry["auth_kind"] == "github_app");
    }
    // Retain any legacy Cloudflare rows until their existing migration succeeds.
    let legacy = c.prepare("SELECT id,kind,label,version,updated,verified FROM project_keys WHERE kind!='github'")?
        .query_map([], |row| Ok(json!({
            "id":row.get::<_,String>(0)?, "kind":row.get::<_,String>(1)?, "label":row.get::<_,String>(2)?,
            "version":row.get::<_,i64>(3)?, "updated":row.get::<_,i64>(4)?, "verified":row.get::<_,Option<i64>>(5)?,
            "app":false, "oauth":false, "auth_kind":"pat", "purpose":"repo_access",
            "github_login":"", "account_type":"", "scopes":[], "private_repos_access":false,
            "orgs":[], "last_error":null, "verified_at":row.get::<_,Option<i64>>(5)?, "unattended_keys_count":0,
        })))?.collect::<Result<Vec<_>,_>>()?;
    keys.extend(legacy);
    let github_sso = crate::api::client_api::github::sso_separation_summary(c)?;
    let mut releases=c.prepare("SELECT id,project,repo,git_ref,revision,action,manifest,host_id,key_id,actor,created,job,status,report,service_id FROM project_releases WHERE status!='planned' ORDER BY status IN ('unknown','running') DESC, job DESC,created DESC LIMIT 100")?
   .query_map([], |r| Ok(json!({"id":r.get::<_,String>(0)?,"project":r.get::<_,String>(1)?,"repo":r.get::<_,String>(2)?,"git_ref":r.get::<_,String>(3)?,"revision":r.get::<_,String>(4)?,"action":r.get::<_,String>(5)?,"manifest":r.get::<_,String>(6)?,"host_id":r.get::<_,String>(7)?,"key_id":r.get::<_,Option<String>>(8)?,"actor":r.get::<_,String>(9)?,"created":r.get::<_,i64>(10)?,"job":r.get::<_,Option<i64>>(11)?,"status":r.get::<_,String>(12)?,"report":r.get::<_,String>(13)?,"service_id":r.get::<_,Option<String>>(14)?})))?
   .collect::<Result<Vec<_>,_>>()?;
    releases.retain(|v|v["key_id"].as_str().is_none_or(|id|require_github_owner(c,id,user).is_ok()));
    Ok(json!({"keys":keys,"releases":releases,"github_sso":github_sso}))
}
async fn overview(State(st): State<AppState>, auth: UnlockedAuth) -> AppResult<Json<Value>> {
    let _ = crate::api::workspaces::migrate_legacy_cloudflare_keys(
        &st,
        &auth.session.identity.username,
    )
    .await;
    let requester=auth.clone();
    let mut data = st.db.with_conn(move|c|{
        crate::api::control::verify_session(c,&requester)?;
        history(c,&requester.session.identity.username)
    }).await?;
    let details = github::overview(&st, &auth).await?;
    data["github_enabled"] = details["enabled"].clone();
    data["github_app"] = details;
    Ok(Json(data))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveKey {
    id: Option<String>,
    version: Option<i64>,
    kind: String,
    label: String,
    token: String,
}
fn aad(id: &str, kind: &str) -> String {
    format!("project-key:{kind}:{id}")
}
fn audit(c: &Connection, action: &str, target: &str, actor: &str) -> AppResult<()> {
    c.execute(
        "INSERT INTO jobs(kind,target,actor,finished,status) VALUES(?,?,?,unixepoch(),'success')",
        params![action, target, actor],
    )?;
    Ok(())
}
fn editable(c: &Connection, id: &str) -> AppResult<()> {
    if c.query_row(
        "SELECT EXISTS(SELECT 1 FROM project_releases WHERE key_id=? AND status='running')",
        [id],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(AppError::Conflict("部署正在使用此密钥".into()));
    }
    Ok(())
}

async fn save_key(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(input): Json<SaveKey>,
) -> AppResult<Json<Value>> {
    let SaveKey {
        id,
        kind,
        version,
        label,
        token,
    } = input;
    if kind != "github" {
        return Err(bad("云服务凭据请统一在「工作空间 → 云账户」配置与管理，密钥库仅保留部署凭据"));
    }
    if id.is_some() && version.is_none() {
        return Err(stale());
    }
    Ok(Json(crate::api::client_api::github::save_pat(
        &st, auth, id, version, label, token, false,
    ).await?))
}

#[derive(Deserialize)]
struct Remove {
    version: i64,
    confirm: String,
}
async fn remove_key(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<Remove>,
) -> AppResult<Json<Value>> {
    let removed = id.clone();
    let result = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            crate::api::control::verify_session(&tx, &auth)?;
            if tx.prepare("SELECT 1 FROM project_keys WHERE id=? AND kind='github'")?.exists([&id])? {
                require_github_owner(&tx,&id,&auth.session.identity.username)?;
            }
            editable(&tx, &id)?;
            if tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM project_services WHERE key_id=?)",
                [&id],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(AppError::Conflict(
                    "有服务正在引用此来源，请先变更服务的仓库连接或密钥".into(),
                ));
            }
            if tx.execute(
                "DELETE FROM project_keys WHERE id=? AND version=? AND label=?",
                params![id, req.version, req.confirm],
            )? != 1
            {
                return Err(stale());
            }
            audit(&tx, "key.delete", &id, &auth.session.identity.username)?;
            tx.commit()?;
            Ok(Json(json!({"removed":true})))
        })
        .await?;
    github::forget_tokens(&st, &removed).await;
    Ok(result)
}

pub(crate) struct Credential {
    pub(crate) version: i64,
    pub(crate) token: Zeroizing<String>,
}
pub(crate) async fn credential(st: &AppState, id: &str, required: Option<&str>) -> AppResult<Credential> {
    let key = id.to_string();
    let (kind, version, ciphertext) = st
        .db
        .with_conn(move |c| {
            crate::api::client_api::github::require_active_account(c, &key)?;
            c.query_row(
                "SELECT kind,version,ciphertext FROM project_keys WHERE id=?",
                [key],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(stale)
        })
        .await?;
    if required.is_some_and(|k| k != kind) {
        return Err(bad("请选择 GitHub 密钥"));
    }
    let token = st
        .vault
        .decrypt(aad(id, &kind).as_bytes(), &ciphertext)
        .await?;
    let token = if id.starts_with("app-") {
        github::installation_token(st, id, version, &token).await?
    } else {
        token
    };
    // A concurrent suspend, delete or rotation may have happened during App token issuance.
    let key = id.to_owned();
    st.db.with_conn(move |c| {
        crate::api::client_api::github::require_active_account(c, &key)?;
        if !c.query_row("SELECT EXISTS(SELECT 1 FROM project_keys WHERE id=? AND version=?)",
            params![key, version], |r| r.get::<_,bool>(0))? { return Err(stale()); }
        Ok(())
    }).await?;
    Ok(Credential {
        version,
        token,
    })
}

fn client() -> AppResult<Client> {
    let builder = Client::builder()
        .pool_max_idle_per_host(4)
        .pool_idle_timeout(Duration::from_secs(45))
        .user_agent("OpsLink-Projects")
        .redirect(Policy::none())
        .https_only(true)
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(90));
    let builder = crate::security::proxy::apply_to_builder(
        builder,
        crate::security::proxy::ProxyScope::Github,
    )?;
    builder.build().map_err(|_| network())
}
async fn limited(mut response: Response, max: usize) -> AppResult<Vec<u8>> {
    if !response.status().is_success() {
        return Err(status(response.status().as_u16()));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| network())? {
        if bytes.len() + chunk.len() > max {
            return Err(bad("远端文件超出大小限制"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
async fn read_json(response: Response) -> AppResult<Value> {
    let bytes = Zeroizing::new(limited(response, 2 * 1024 * 1024).await?);
    serde_json::from_slice(&bytes).map_err(|_| bad("服务商响应格式错误"))
}
async fn verify(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let res = crate::api::client_api::github::verify_account_inner(
        &st,
        &id,
        auth,
    )
    .await?;
    Ok(Json(res))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Source {
    pub(crate) service_id: Option<String>,
    pub(crate) repo: String,
    pub(crate) git_ref: String,
    pub(crate) host_id: String,
    pub(crate) key_id: Option<String>,
    pub(crate) action: String,
    #[serde(default)]
    pub(crate) manifest: String,
}
fn component(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && !matches!(s, "." | "..")
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn revision_ok(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
// Refs are URL-encoded path segments and never sent to the remote shell.
// GitHub permits valid Unicode branch names, including slash hierarchies.
fn valid_ref(s: &str) -> bool {
    s.len() <= 240
        && !s.starts_with('-')
        && !s.ends_with('.')
        && s != "@"
        && !s.contains("..")
        && !s.contains("@{")
        && !s
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "~^:?*[\\#".contains(c))
        && s.split('/')
            .all(|p| !p.is_empty() && !p.starts_with('.') && !p.ends_with(".lock"))
}
impl Source {
    fn check_service(&self, c: &Connection) -> AppResult<()> {
        crate::api::catalog::check_service(
            c,
            self.service_id.as_deref(),
            &self.host_id,
            &self.repo,
            self.key_id.as_deref(),
            &self.action,
            &self.manifest,
        )
    }
    pub(crate) fn validate(&self) -> AppResult<()> {
        let mut parts = self.repo.split('/');
        if !parts.next().is_some_and(component)
            || !parts.next().is_some_and(component)
            || parts.next().is_some()
        {
            return Err(bad("仓库格式需为 owner/repo"));
        }
        if !valid_ref(&self.git_ref) {
            return Err(bad("请输入有效的分支、标签或提交 SHA"));
        }
        if !matches!(self.action.as_str(), "pull" | "compose") {
            return Err(bad("操作无效"));
        }
        if self.action == "compose"
            && (self.manifest.len() > 240
                || !self.manifest.split('/').all(component)
                || !(self.manifest.ends_with(".yaml") || self.manifest.ends_with(".yml")))
        {
            return Err(bad("请输入仓库内的 Compose 相对路径"));
        }
        if self.action == "pull" && !self.manifest.is_empty() {
            return Err(bad("仅拉取无需 Compose 路径"));
        }
        Ok(())
    }
    fn project(&self) -> String {
        let repo = self.repo.to_ascii_lowercase();
        let mut namespace = format!("{}\0{}\0{}", self.host_id, repo, self.manifest);
        if let Some(service) = &self.service_id {
            namespace.push('\0');
            namespace.push_str(service);
        }
        let hash = blake3::hash(namespace.as_bytes()).to_hex();
        let name = repo
            .split('/')
            .next_back()
            .unwrap_or_default()
            .replace('.', "-");
        format!("ol-{}-{}", &name[..name.len().min(32)], &hash[..12])
    }
}

fn api_get(
    client: &Client,
    repo: &str,
    path: &str,
    key: Option<&Credential>,
) -> reqwest::RequestBuilder {
    let req = client
        .get(format!("https://api.github.com/repos/{repo}/{path}"))
        .header("Accept", "application/vnd.github+json");
    if let Some(k) = key {
        req.bearer_auth(k.token.as_str())
    } else {
        req
    }
}

async fn resolve(source: &Source, key: Option<&Credential>) -> AppResult<String> {
    let client = client()?;
    let git_ref: String = url::form_urlencoded::byte_serialize(source.git_ref.as_bytes()).collect();
    let req = api_get(&client, &source.repo, &format!("commits/{git_ref}"), key);
    let head = read_json(req.send().await.map_err(|_| network())?).await?;
    let rev = head["sha"]
        .as_str()
        .filter(|v| revision_ok(v))
        .ok_or_else(|| bad("未取得 GitHub 提交标识"))?
        .to_string();
    if source.action == "compose" {
        let req = api_get(
            &client,
            &source.repo,
            &format!("contents/{}", source.manifest),
            key,
        )
        .query(&[("ref", &rev)]);
        let file = read_json(req.send().await.map_err(|_| network())?).await?;
        if file["type"] != "file"
            || file["path"] != source.manifest
            || !file["size"]
                .as_u64()
                .is_some_and(|n| (1..=262144).contains(&n))
        {
            return Err(bad("Compose 文件不存在、为空或超过 256 KiB"));
        }
    }
    Ok(rev)
}

fn check_download(url: &reqwest::Url) -> AppResult<()> {
    if url.scheme() != "https"
        || url.host_str() != Some("codeload.github.com")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
    {
        return Err(bad("GitHub 下载地址无效"));
    }
    Ok(())
}

async fn archive(s: &Release, key: Option<&Credential>) -> AppResult<Vec<u8>> {
    let client = client()?;
    let response = api_get(
        &client,
        &s.source.repo,
        &format!("tarball/{}", s.revision),
        key,
    )
    .send()
    .await
    .map_err(|_| network())?;
    let response = if response.status() == 302 {
        let location = response
            .headers()
            .get("Location")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| reqwest::Url::parse(v).ok())
            .ok_or_else(|| bad("GitHub 下载地址缺失"))?;
        check_download(&location)?;
        // Deliberately do not forward Authorization on this signed redirect.
        client.get(location).send().await.map_err(|_| network())?
    } else {
        response
    };
    let data = limited(response, 32 * 1024 * 1024).await?;
    if !data.starts_with(&[0x1f, 0x8b]) {
        return Err(bad("GitHub 返回了无效压缩包"));
    }
    Ok(data)
}
pub(super) async fn target(db: &Database, id: &str) -> AppResult<(String, String)> {
    let host = db
        .get_host(id.to_string())
        .await?
        .ok_or_else(|| bad("主机不存在"))?;
    let known = db
        .get_known_host(host.hostname.clone(), host.port)
        .await?
        .ok_or_else(|| bad("请先连接该主机并核实 SSH 指纹"))?;
    let stamp = blake3::hash(
        serde_json::to_string(&(
            host.id,
            host.updated_at,
            host.hostname,
            host.port,
            host.username,
            host.jump_host_id,
        ))?
        .as_bytes(),
    )
    .to_hex()
    .to_string();
    Ok((stamp, known.fingerprint))
}

async fn plan(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(source): Json<Source>,
) -> AppResult<Json<Value>> {
    make_plan(
        st,
        source,
        auth.session.identity.username,
        auth.session.token_hash,
    )
    .await
}

// Only stored services can be deployed by an external client. Client preview
// identifiers have their own namespace and are never usable as web sessions.
pub(super) async fn client_preview(
    st: &AppState,
    owner: &str,
    key: &str,
    host: &str,
    service: &str,
) -> AppResult<Value> {
    st.vault.ensure_unlocked().await?;
    let (host, service) = (host.to_owned(), service.to_owned());
    let source=st.db.with_conn(move|c|{
        c.query_row("SELECT id,repo,git_ref,host_id,key_id,action,manifest FROM project_services WHERE id=? AND host_id=?",params![service,host],|r|Ok(Source{
          service_id:r.get(0)?,repo:r.get(1)?,git_ref:r.get(2)?,host_id:r.get(3)?,key_id:r.get(4)?,action:r.get(5)?,manifest:r.get(6)?
        })).optional()?.ok_or_else(stale)
    }).await?;
    let mut result = make_plan(
        st.clone(),
        source.clone(),
        owner.into(),
        format!("client:{key}"),
    )
    .await?
    .0;
    result["repo"] = json!(source.repo);
    result["action"] = json!(source.action);
    result["service_id"] = json!(source.service_id);
    Ok(result)
}
// Web previews use the private credential. An external service preview in
// another workspace must also hold a live grant for this particular repository.
fn source_access(c:&Connection,source:&Source,actor:&str,session:&str)->AppResult<()> {
    let Some(id)=source.key_id.as_deref() else {return Ok(());};
    crate::api::client_api::github::require_active_account(c,id)?;
    if let Some(kid)=session.strip_prefix("client:") {
        let ws:String=c.query_row("SELECT coalesce(p.workspace_id,'personal') FROM client_keys k
            LEFT JOIN access_key_profiles p ON p.key_kind='client' AND p.key_id=k.id
            WHERE k.id=? AND k.owner=? AND k.revoked IS NULL AND k.expires>unixepoch()",
            params![kid,actor],|r|r.get(0)).optional()?.ok_or_else(stale)?;
        if ws!="personal" {
            require_key_github_binding(c,"client",kid,id,false,false)?;
            let allowlist:String=c.query_row("SELECT g.repo_allowlist_json FROM access_key_github_grants g
                JOIN client_keys k ON k.id=g.key_id
                WHERE g.key_kind='client' AND g.key_id=? AND g.account_id=? AND g.allow_read=1
                AND EXISTS(SELECT 1 FROM json_each(k.scopes) WHERE value='github.read')",
                params![kid,id],|r|r.get(0)).optional()?.ok_or_else(stale)?;
            let repos:Vec<String>=serde_json::from_str(&allowlist)?;
            let (owner,repo)=source.repo.split_once('/').ok_or_else(stale)?;
            if !crate::api::client_api::github::repo_allowed(&repos,owner,repo) {return Err(stale());}
            return Ok(());
        }
    }
    require_github_owner(c,id,actor)
}

async fn make_plan(
    st: AppState,
    source: Source,
    actor: String,
    session: String,
) -> AppResult<Json<Value>> {
    source.validate()?;
    let (saved,principal,proof)=(source.clone(),actor.clone(),session.clone());
    st.db.with_conn(move |c| {
        saved.check_service(c)?;
        source_access(c,&saved,&principal,&proof)
    }).await?;
    let (stamp, fingerprint) = target(&st.db, &source.host_id).await?;
    let key = if let Some(id) = source.key_id.as_deref() {
        Some(credential(&st, id, Some("github")).await?)
    } else {
        None
    };
    let version = key.as_ref().map(|k| k.version);
    let revision = timeout(Duration::from_secs(30), resolve(&source, key.as_ref()))
        .await
        .map_err(|_| network())??;
    let checks = if source.action == "compose" {
        Some(checks::review(&source.repo, &revision, key.as_ref()).await?)
    } else {
        None
    };
    let id = Uuid::new_v4().to_string();
    let project = source.project();
    st.db.with_conn(move|c|{
  let tx=c.unchecked_transaction()?;
  source.check_service(&tx)?;
  source_access(&tx,&source,&actor,&session)?;
  if let Some(ref account) = source.key_id {
      crate::api::client_api::github::require_active_account(&tx, account)?;
      if !tx.prepare_cached("SELECT 1 FROM project_keys WHERE id=? AND version=?")?
          .exists(params![account,version])? { return Err(stale()); }
  }
  tx.execute("DELETE FROM project_releases WHERE status='planned' AND created<unixepoch()-600",[])?;
  tx.execute("INSERT INTO project_releases(id,project,repo,git_ref,revision,action,manifest,host_id,host_stamp,fingerprint,key_id,key_version,actor,session_hash,service_id)
   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
   params![id,project,source.repo,source.git_ref,revision,source.action,source.manifest,source.host_id,stamp,fingerprint,source.key_id,version,actor,session,source.service_id])?;
  tx.commit()?;
  let mut preview=json!({"id":id,"project":project,"revision":revision,"fingerprint":fingerprint});
  if let Some(checks)=checks { preview["checks"]=checks; }
  Ok(Json(preview))
 }).await
}

struct Release {
    actor:String,
    client_context:String,
    id: String,
    project: String,
    source: Source,
    revision: String,
    version: Option<i64>,
    stamp: String,
    fingerprint: String,
    job: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    confirm: String,
}

fn claim(
    c: &Connection,
    id: String,
    actor: &str,
    session: &str,
    confirm: &str,
) -> AppResult<Release> {
    let tx = c.unchecked_transaction()?;
    let mut s=tx.query_row(
  "SELECT project,repo,git_ref,revision,action,manifest,host_id,host_stamp,fingerprint,key_id,key_version,service_id
  FROM project_releases WHERE id=? AND actor=? AND session_hash=? AND status='planned' AND created BETWEEN unixepoch()-600 AND unixepoch()",
  params![id,actor,session],|r|Ok(Release{actor:actor.to_owned(),client_context:if session.starts_with("client:"){session.to_owned()}else{String::new()},id:id.clone(),project:r.get(0)?,source:Source{
    repo:r.get(1)?,git_ref:r.get(2)?,action:r.get(4)?,manifest:r.get(5)?,host_id:r.get(6)?,key_id:r.get(9)?,service_id:r.get(11)?},
    revision:r.get(3)?,stamp:r.get(7)?,fingerprint:r.get(8)?,version:r.get(10)?,job:0})).optional()?.ok_or_else(stale)?;
    s.source.validate()?;
    s.source.check_service(&tx)?;
    source_access(&tx,&s.source,actor,session)?;
    if s.source.project() != s.project
        || !revision_ok(&s.revision)
        || Uuid::parse_str(&s.id).is_err()
        || s.source.repo != confirm
    {
        return Err(bad("请确认完整仓库名"));
    }
    if tx.query_row("SELECT EXISTS(SELECT 1 FROM project_releases WHERE project=? AND (status IN ('running','unknown') OR (created>(SELECT created FROM project_releases WHERE id=?) AND status!='planned')))",params![s.project,id],|r|r.get::<_,bool>(0))?{
   return Err(AppError::Conflict("请检查运行中的部署或上次结果，并重新预览".into()));
 }
    if let Some(key) = &s.source.key_id
        && !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM project_keys WHERE id=? AND version=? AND kind='github')",
            params![key, s.version],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(stale());
    }
    let kind = if s.source.action == "compose" {
        "project.deploy"
    } else {
        "project.pull"
    };
    tx.execute(
        "INSERT INTO jobs(kind,target,actor) VALUES(?,?,?)",
        params![kind, format!("{} · {}", s.source.host_id, s.project), actor],
    )?;
    s.job = tx.last_insert_rowid();
    tx.execute(
        "DELETE FROM project_releases WHERE project=? AND status='planned' AND id!=?",
        params![s.project, id],
    )?;
    tx.execute("UPDATE project_releases SET status='running',job=?,session_hash=NULL,report='下载指定版本' WHERE id=?",params![s.job,id])?;
    tx.commit()?;
    Ok(s)
}

fn finalize(c: &Connection, job: i64, state: &str, report: &str) -> AppResult<()> {
    let tx = c.unchecked_transaction()?;
    tx.execute(
        "UPDATE project_releases SET status=?,report=? WHERE job=? AND status='running'",
        params![state, report, job],
    )?;
    tx.execute(
        "UPDATE jobs SET status=?,report=?,finished=unixepoch() WHERE id=? AND status='running'",
        params![state, report, job],
    )?;
    tx.commit()?;
    Ok(())
}

pub async fn reconcile(db: &Database) -> AppResult<()> {
    db.with_conn(|c|{
  let tx=c.unchecked_transaction()?;
  let report="服务中断，执行结果待核实。请在主机确认状态，系统不会自动重试。";
  tx.execute("UPDATE jobs SET status='unknown',report=?,finished=unixepoch() WHERE id IN (SELECT job FROM project_releases WHERE status='running')",[report])?;
  tx.execute("UPDATE project_releases SET status='unknown',report=? WHERE status='running'",[report])?;
  tx.execute("DELETE FROM project_releases WHERE status='planned'",[])?;
  tx.commit()?;
  Ok(())
 }).await
}

async fn review(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<Confirm>,
) -> AppResult<Json<Value>> {
    st.db.with_conn(move |c|{
  let tx=c.unchecked_transaction()?;
  crate::api::control::verify_session(&tx,&auth)?;
  let key:Option<String>=tx.query_row("SELECT key_id FROM project_releases WHERE id=?",[&id],|r|r.get(0)).optional()?.ok_or_else(stale)?;
  if let Some(key)=key {require_github_owner(&tx,&key,&auth.session.identity.username)?;}
  if tx.execute("UPDATE project_releases SET status='reviewed' WHERE status='unknown' AND id=? AND repo=?",params![id,req.confirm])?!=1{return Err(stale())}
  audit(&tx,"project.review",&id,&auth.session.identity.username)?;
  tx.commit()?;
  Ok(Json(json!({"reviewed":true})))
 }).await
}

const UNKNOWN: &str = "SSH 中断或超时，请先核实远端状态，再标记为已核实。";
fn shell(s: &Release, len: usize) -> String {
    // Source was validated at claim, id is a UUID, and project is server-generated.
    let manifest = if s.source.action == "pull" {
        "-"
    } else {
        &s.source.manifest
    };
    format!(
        "set -- '{}' '{}' '{}' '{}'\n{}",
        s.project,
        s.id,
        manifest,
        len,
        include_str!("deploy_project.sh")
    )
}
fn outcome(code: Option<u32>, pull: bool) -> (&'static str, &'static str) {
    match code {
        Some(0) if pull => ("success", "已拉取到独立目录，未运行仓库代码"),
        Some(0) => ("success", "Compose 配置检查通过，服务已启动并完成等待检查"),
        Some(50) => ("failed", "无法创建独立版本目录，请检查主目录、权限或磁盘"),
        Some(51) => ("failed", "项目已加锁，请检查 flock 和其他运行中的部署"),
        Some(52) => ("failed", "目标主机需安装 GNU tar"),
        Some(53) => ("failed", "归档传输或解压失败"),
        Some(54) => (
            "failed",
            "解压后超过 256 MiB、2 万项或包含链接和不支持的路径",
        ),
        Some(55) => ("failed", "未找到 Compose 清单"),
        Some(56) => ("failed", "无法访问 Docker，请检查安装和权限"),
        Some(57) => ("failed", "同名 Compose 项目已存在于其他目录"),
        Some(58) => (
            "failed",
            "Compose 配置校验失败，请检查文件、环境变量或 Compose 版本",
        ),
        Some(59) => (
            "unknown",
            "Compose 启动或等待失败，可能已部分更新，请核实服务",
        ),
        Some(60) => ("failed", "每个服务都需要带 @sha256 摘要的镜像和支持配置哈希的 Docker Compose"),
        Some(61) => ("failed", "目标主机无法拉取或验证指定摘要的镜像，服务未更新"),
        Some(62) => ("failed", "启动失败，已恢复上次的 Compose 配置并通过等待检查，数据变更未回滚"),
        Some(63) => ("unknown", "服务已启动，但保存当前版本失败，请核实服务与版本记录"),
        Some(64) => ("failed", "版本记录或配置已变更，或上一版本的镜像已缺失，服务未更新"),
        _ => ("unknown", UNKNOWN),
    }
}

async fn deploy(
    st: &AppState,
    epoch: &str,
    s: &Release,
    client: Option<&(String, String)>,
) -> AppResult<(&'static str, &'static str)> {
    let verify = || async {
        if let Some((request, owner)) = client {
            super::client_api::write_guard::verify(
                st,
                request,
                owner,
                &s.source.host_id,
                "service_deploy",
                epoch,
            )
            .await?;
        }
        let source = s.source.clone();
        let version = s.version;
        let (principal,client_context)=(s.actor.clone(),s.client_context.clone());
        st.db.with_conn(move|c|{
            source.check_service(c)?;
            source_access(c,&source,&principal,&client_context)?;
            if let Some(ref id)=source.key_id {
                crate::api::client_api::github::require_active_account(c, id)?;
            }
            if let Some(id)=source.key_id && !c.query_row("SELECT EXISTS(SELECT 1 FROM project_keys WHERE id=? AND version=? AND kind='github')",
                params![id,version],|r|r.get::<_,bool>(0))?{return Err(stale())}
            Ok::<_,AppError>(())
        }).await
    };
    verify().await?;
    let _guard = st.jobs.compose_lock(&s.source.host_id)?;
    if st.vault.epoch().await.as_deref() != Some(epoch) {
        return Err(AppError::VaultLocked);
    }
    let key = if let Some(id) = s.source.key_id.as_deref() {
        let k = credential(st, id, Some("github")).await?;
        if s.version != Some(k.version) {
            return Err(stale());
        }
        Some(k)
    } else {
        None
    };
    let data = archive(s, key.as_ref()).await?;
    let job = s.job;
    st.db.with_conn(move|c|{
   c.execute("UPDATE project_releases SET report='传输与校验版本' WHERE job=? AND status='running'",[job])?;
   Ok(())
 }).await?;
    let host = &s.source.host_id;
    let expected = (&s.stamp, &s.fingerprint);
    let (stamp, fingerprint) = target(&st.db, host).await?;
    if (&stamp, &fingerprint) != expected {
        return Err(stale());
    }
    verify().await?;
    let dedicated = SshPool::strict();
    let result = async {
        let ssh = dedicated.get_or_connect(host, &st.db, &st.vault).await?;
        // A failed or newly queued rerun invalidates even an approved plan.
        // Re-check the immutable SHA immediately before the SSH write boundary.
        if s.source.action == "compose" {
            checks::review(&s.source.repo, &s.revision, key.as_ref()).await?;
        }
        drop(key);
        let (stamp, fingerprint) = target(&st.db, host).await?;
        if (&stamp, &fingerprint) != expected || ssh.fingerprint != s.fingerprint {
            return Err(stale());
        }
        if st.vault.epoch().await.as_deref() != Some(epoch) {
            return Err(AppError::VaultLocked);
        }
        verify().await?;
        let (mut channel, _lease) = ssh.open_exec_stream(&shell(s, data.len())).await?;
        let run = async {
            channel.data(&data[..]).await.ok()?;
            channel.eof().await.ok()?;
            while let Some(m) = channel.wait().await {
                if let russh::ChannelMsg::ExitStatus { exit_status } = m {
                    return Some(exit_status);
                }
            }
            None
        };
        let result = timeout(Duration::from_secs(900), run).await.ok().flatten();
        let _ = channel.close().await;
        Ok(outcome(result, s.source.action == "pull"))
    }
    .await;
    dedicated.disconnect_all().await;
    result
}

async fn start(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<Confirm>,
) -> AppResult<Json<Value>> {
    let actor = auth.session.identity.username.clone();
    let session = auth.session.token_hash.clone();
    let s = st
        .db
        .with_conn(move |c| claim(c, id, &actor, &session, &req.confirm))
        .await?;
    let epoch = auth.session.identity.grant.ok_or(AppError::VaultLocked)?;
    launch_release(st, s, epoch, None)
}

pub(super) async fn client_deploy(
    st: &AppState,
    owner: &str,
    key: &str,
    host: &str,
    epoch: &str,
    args: &Value,
    request: &str,
) -> AppResult<Value> {
    super::client_api::write_guard::verify(st, request, owner, host, "service_deploy", epoch)
        .await?;
    let grant = Some((request.to_owned(), owner.to_owned()));
    let client = format!("client:{key}");
    let owner = owner.to_owned();
    let host = host.to_owned();
    let args = args.clone();
    let release=st.db.with_conn(move|c|{
        let id=args["preview_id"].as_str().ok_or_else(stale)?;
        let repo=args["repo"].as_str().ok_or_else(stale)?;
        let sha=args["revision"].as_str().ok_or_else(stale)?;
        let service=args["service_id"].as_str().ok_or_else(stale)?;
        if !c.query_row("SELECT EXISTS(SELECT 1 FROM project_releases WHERE id=? AND service_id=? AND host_id=? AND revision=? AND repo=?)",params![id,service,host,sha,repo],|r|r.get::<_,bool>(0))?{return Err(stale())}
        claim(c,id.to_owned(),&owner,&client,repo)
    }).await?;
    let mut launched = launch_release(st.clone(), release, epoch.to_string(), grant)?.0;
    launched["state"] = json!("submitted");
    Ok(launched)
}
fn launch_release(
    st: AppState,
    s: Release,
    epoch: String,
    client: Option<(String, String)>,
) -> AppResult<Json<Value>> {
    let job = s.job;
    tokio::spawn(async move {
        let (state, report) = match timeout(
            Duration::from_secs(1080),
            deploy(&st, &epoch, &s, client.as_ref()),
        )
        .await
        {
            Ok(Ok((status, report))) => (status, report.to_owned()),
            Ok(Err(
                AppError::BadRequest(message)
                | AppError::Upstream(message)
                | AppError::Conflict(message),
            )) => ("failed", message),
            Ok(Err(AppError::VaultLocked)) => ("failed", "凭据库已锁定".into()),
            Ok(Err(_)) => ("failed", "部署准备失败，请检查主机、SSH 指纹和密钥".into()),
            Err(_) => ("unknown", UNKNOWN.to_owned()),
        };
        if st
            .db
            .with_conn(move |c| finalize(c, job, state, &report))
            .await
            .is_err()
        {
            tracing::error!(job, "Cannot persist deployment status");
        }
    });
    Ok(Json(json!({"job":job})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{auth::{AuthSession, SESSION_COOKIE_NAME, hash_session_token}, identity::{Credentials, lookup}};
    fn source() -> Source {
        Source {
            service_id: None,
            repo: "team/lab".into(),
            git_ref: "release/v1".into(),
            host_id: "host".into(),
            key_id: None,
            action: "compose".into(),
            manifest: "deploy/compose.yml".into(),
        }
    }
    #[test]
    fn compose_names_stay_stable_and_distinct_across_environments() {
        let mut a = source();
        let ad_hoc = a.project();
        a.service_id = Some(Uuid::new_v4().to_string());
        let saved = a.project();
        assert_ne!(saved, ad_hoc);
        a.git_ref = "release/版本二".into();
        assert!(a.validate().is_ok());
        assert_eq!(a.project(), saved);
        a.service_id = Some(Uuid::new_v4().to_string());
        assert_ne!(a.project(), saved);
    }
    #[test]
    fn validates_untrusted_paths_and_pins_codeload() {
        let s = source();
        assert!(s.validate().is_ok());
        for raw in [
            "https://evil.test",
            "user:x@github.com/path",
            "team/lab/extra",
            "../lab",
            "a/$(id)",
        ] {
            let mut v = s.clone();
            v.repo = raw.into();
            assert!(v.validate().is_err());
        }
        for raw in [
            "/compose.yml",
            "dir/../../x.yml",
            "$(id).yml",
            "dir/--other.yml",
            "a\\x.yml",
            "build.yml;echo hi",
            "a\0x.yml",
        ] {
            let mut v = s.clone();
            v.manifest = raw.into();
            assert!(v.validate().is_err());
        }
        for raw in [
            "/main",
            "main..beta",
            "../foo",
            "feature?ref=main",
            "-u",
            "r#token",
        ] {
            let mut v = s.clone();
            v.git_ref = raw.into();
            assert!(v.validate().is_err());
        }
        for url in [
            "https://codeload.github.com.example.org/file",
            "http://codeload.github.com/file",
            "https://codeload.github.com:99/file",
            "https://token@codeload.github.com/file",
            "https://127.0.0.1/file",
        ] {
            assert!(check_download(&reqwest::Url::parse(url).unwrap()).is_err());
        }
        assert!(
            check_download(
                &reqwest::Url::parse("https://codeload.github.com/team/repo/commit?token=signed")
                    .unwrap()
            )
            .is_ok()
        );
    }
    #[tokio::test]
    async fn encrypted_write_only_key_rotation_and_lock() -> AppResult<()> {
        let db = Database::open_in_memory()?;
        let mut config = crate::config::Config::from_env();
        let dir = tempfile::tempdir().unwrap();
        config.data_dir = dir.path().into();
        let st = AppState::new(config, db.clone());
        let (jar, _) = crate::api::auth::setup(
            State(st.clone()), axum_extra::extract::cookie::CookieJar::new(),
            Json(Credentials { username:"owner321".into(),password:"fixture-only-password-01".into(), ..Default::default() })
        ).await?;
        let hash = hash_session_token(jar.get(SESSION_COOKIE_NAME).unwrap().value());
        let actor = lookup(&st,hash.clone()).await?;
        let auth = || UnlockedAuth {session: AuthSession {token_hash:hash.clone(), identity:actor.clone()}};
        let router = Router::new()
            .route("/user", get(|headers:axum::http::HeaderMap| async move {
                let token = headers["authorization"].to_str().unwrap();
                let id = if token.ends_with("different-owner") { 43 } else { 42 };
                Json(json!({"id":id,"login":"same-name"}))
            }))
            .route("/user/orgs", get(|| async { Json(json!([])) }))
            .route("/user/repos", get(|| async { Json(json!([])) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server=tokio::spawn(async move {axum::serve(listener,router).await.unwrap()});
        let _guard=crate::api::client_api::github::lock_test_github_api_base(url).await;
        let input = |id: Option<String>, token: &str| SaveKey {
            version: id.as_ref().map(|_| 1),
            id,
            kind: "github".into(),
            label: "Release".into(),
            token: token.into(),
        };
        let saved = save_key(
            State(st.clone()),
            auth(),
            Json(input(None, "fixture-private-v1")),
        )
        .await?
        .0;
        let id = saved["id"].as_str().unwrap().to_string();
        assert!(credential(&st, &id, Some("cloudflare")).await.is_err());
        let swapped = save_key(
            State(st.clone()), auth(), Json(input(Some(id.clone()), "fixture-different-owner"))
        ).await.unwrap_err();
        assert_eq!(swapped.code(), "GITHUB_IDENTITY_MISMATCH");
        assert_eq!(credential(&st, &id, Some("github")).await?.version, 1);
        let _ = save_key(
            State(st.clone()),
            auth(),
            Json(input(Some(id.clone()), "fixture-private-v2")),
        )
        .await?;
        assert!(
            save_key(
                State(st.clone()),
                auth(),
                Json(input(Some(id.clone()), "expired-write"))
            )
            .await
            .is_err()
        );
        server.abort();
        let k = credential(&st, &id, Some("github")).await?;
        assert_eq!(k.version, 2);
        assert_eq!(k.token.as_str(), "fixture-private-v2");
        let snapshot = db.with_conn(|c|history(c,"owner321")).await?.to_string();
        assert!(!snapshot.contains("fixture-private") && !snapshot.contains("ciphertext"));
        let stored = db
            .with_conn(|c| {
                Ok(c.query_row("SELECT ciphertext FROM project_keys", [], |r| {
                    r.get::<_, String>(0)
                })?)
            })
            .await?;
        assert!(!stored.contains("fixture-private"));
        st.vault.lock().await;
        assert!(matches!(
            credential(&st, &id, None).await,
            Err(AppError::VaultLocked)
        ));
        Ok(())
    }
    #[tokio::test]
    async fn deployment_requires_matching_session_confirmation_and_reconciliation() -> AppResult<()>
    {
        let db = Database::open_in_memory()?;
        db.with_conn(|c|{
      let id=Uuid::new_v4().to_string();
      let project=source().project();
      c.execute("INSERT INTO project_releases(id,project,repo,git_ref,revision,action,manifest,host_id,host_stamp,fingerprint,actor,session_hash) VALUES(?,?,'team/lab','release/v1',?,'compose','deploy/compose.yml','host','test','test','alice','session')",params![id,project,"a".repeat(40)])?;
      assert!(claim(c,id.clone(),"other","session","team/lab").is_err());
      assert!(claim(c,id.clone(),"alice","other","team/lab").is_err());
      assert!(claim(c,id.clone(),"alice","session","team/demo").is_err());
      let s=claim(c,id.clone(),"alice","session","team/lab")?;
      assert_eq!(s.revision,"a".repeat(40));
      assert!(!shell(&s,50).contains("release/v1"));
      assert!(claim(c,id,"alice","session","team/lab").is_err());
      Ok(())
   }).await?;
        reconcile(&db).await?;
        reconcile(&db).await?;
        let data = db.with_conn(|c|history(c,"alice")).await?;
        assert_eq!(data["releases"].as_array().unwrap().len(), 1);
        assert_eq!(data["releases"][0]["status"], "unknown");
        assert_eq!(outcome(Some(59), false).0, "unknown");
        for code in [60, 61, 62, 64] {
            assert_eq!(outcome(Some(code), false).0, "failed");
        }
        assert_eq!(outcome(Some(63), false).0, "unknown");
        assert_eq!(outcome(None, false).0, "unknown");
        Ok(())
    }
}
