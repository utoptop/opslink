//! Workspace projects and the independently registered repository provider.
use crate::{
    error::{AppError, AppResult},
    security::{auth::UnlockedAuth, identity::env},
    state::AppState,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    response::{IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/projects/catalog", get(list))
        .route("/projects/catalog/{kind}", post(save))
        .route("/projects/catalog/{kind}/{id}", delete(remove))
        .route("/projects/github/manifest", post(manifest))
        .route("/projects/github/manifest/callback", get(convert))
        .layer(DefaultBodyLimit::max(16384))
}
fn bad(v: &str) -> AppError {
    AppError::BadRequest(v.into())
}
fn stale() -> AppError {
    AppError::Conflict("记录已变化、同名或仍被引用，请刷新后重试".into())
}
fn action(c: &Connection, key: &str, id: &str, actor: &str) -> AppResult<()> {
    c.execute(
        "INSERT INTO jobs(kind,target,actor,finished,status) VALUES(?,?,?,unixepoch(),'success')",
        params![key, id, actor],
    )?;
    Ok(())
}
fn table(kind: &str) -> AppResult<&'static str> {
    match kind {
        "projects" => Ok("projects"),
        "environments" => Ok("project_environments"),
        "services" => Ok("project_services"),
        _ => Err(bad("未知资源")),
    }
}
fn data(c: &Connection) -> AppResult<Value> {
    let mut obj = json!({});
    for (key, sql) in [
        (
            "projects",
            "SELECT json_object('id',id,'name',name,'description',description,'version',version) FROM projects ORDER BY name",
        ),
        (
            "environments",
            "SELECT json_object('id',id,'project_id',project_id,'name',name,'version',version) FROM project_environments ORDER BY rowid",
        ),
        (
            "services",
            "SELECT json_object('id',id,'environment_id',environment_id,'name',name,'host_id',host_id,'repo',repo,'git_ref',git_ref,'key_id',key_id,'manifest',manifest,'action',action,'version',version) FROM project_services ORDER BY name",
        ),
    ] {
        let mut stmt = c.prepare_cached(sql)?;
        let mut rows = stmt.query([])?;
        let mut list = vec![];
        while let Some(r) = rows.next()? {
            list.push(serde_json::from_str::<Value>(&r.get::<_, String>(0)?)?)
        }
        obj[key] = Value::Array(list);
    }
    let source = if env("OPSLINK_GITHUB_APP_ID").is_some() {
        "file"
    } else if c.query_row(
        "SELECT EXISTS(SELECT 1 FROM github_registration)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        "vault"
    } else {
        "none"
    };
    let origin = origin();
    obj["github"] = json!({"source":source,"origin":origin,"can_create":source=="none"&&origin.starts_with("https://")});
    Ok(obj)
}
async fn list(State(st): State<AppState>, _: UnlockedAuth) -> AppResult<Json<Value>> {
    Ok(Json(st.db.with_conn(data).await?))
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Entry {
    id: Option<String>,
    version: Option<i64>,
    name: String,
    description: String,
    project_id: String,
    environment_id: String,
    host_id: String,
    repo: String,
    git_ref: String,
    key_id: Option<String>,
    manifest: String,
    action: String,
}
fn mutable(c: &Connection, id: &str) -> AppResult<()> {
    if c.query_row("SELECT EXISTS(SELECT 1 FROM project_releases WHERE service_id=? AND status IN ('running','unknown'))",[id],|r|r.get::<_,bool>(0))?{return Err(AppError::Conflict("服务正在部署或上次部署待核实".into()))}
    Ok(())
}
fn write(c: &Connection, kind: &str, mut item: Entry, actor: &str) -> AppResult<Value> {
    let tbl = table(kind)?;
    item.name = item.name.trim().to_string();
    if item.name.is_empty()
        || item.name.chars().count() > 64
        || item.name.chars().any(char::is_control)
        || item.description.chars().count() > 500
        || item.description.contains('\0')
    {
        return Err(bad("名称需为 1–64 个字符，描述最多 500 个字符"));
    }
    let tx = c.unchecked_transaction()?;
    let insert = item.id.is_none();
    let id = item.id.unwrap_or_else(|| Uuid::new_v4().to_string());
    if !insert {
        let version = tx
            .query_row(
                &format!("SELECT version FROM {tbl} WHERE id=?"),
                [&id],
                |r| r.get::<_, i64>(0),
            )
            .optional()?;
        if version.is_none() || version != item.version {
            return Err(stale());
        }
    }
    let n=match (kind,insert){
  ("projects",true)=>{
    tx.execute("INSERT INTO projects(id,name,description) VALUES(?,?,?)",params![id,item.name,item.description]).map_err(|_|stale())?;
    tx.execute("INSERT INTO project_environments(id,project_id,name) VALUES(?,?,'production')",params![Uuid::new_v4().to_string(),id])
  },
  ("projects",false)=>tx.execute("UPDATE projects SET name=?,description=?,version=version+1 WHERE id=?",params![item.name,item.description,id]),
  ("environments",true)=>tx.execute("INSERT INTO project_environments(id,project_id,name) VALUES(?,?,?)",params![id,item.project_id,item.name]),
  ("environments",false)=>tx.execute("UPDATE project_environments SET name=?,version=version+1 WHERE id=? AND project_id=?",params![item.name,id,item.project_id]),
  ("services",_)=>{
    mutable(&tx,&id)?;
    if item.action=="pull"{item.manifest.clear()}
    if item.key_id.as_deref()==Some(""){item.key_id=None;}
    let source=super::projects::Source{service_id:Some(id.clone()),host_id:item.host_id,key_id:item.key_id,action:item.action,repo:item.repo,git_ref:item.git_ref,manifest:item.manifest};
    source.validate()?;
    if let Some(key)=&source.key_id && !tx.query_row("SELECT EXISTS(SELECT 1 FROM project_keys WHERE id=? AND kind='github')",[key],|r|r.get::<_,bool>(0))?{return Err(bad("无效的 GitHub 连接"))}
    let query=if insert{
      "INSERT INTO project_services(name,host_id,repo,git_ref,key_id,manifest,action,id,environment_id) VALUES(?,?,?,?,?,?,?,?,?)"
    }else{
      tx.execute("DELETE FROM project_releases WHERE service_id=? AND status='planned'",[&id])?;
      "UPDATE project_services SET name=?,host_id=?,repo=?,git_ref=?,key_id=?,manifest=?,action=?,version=version+1 WHERE id=? AND environment_id=?"
    };
    tx.execute(query,params![item.name,source.host_id,source.repo,source.git_ref,source.key_id,source.manifest,source.action,id,item.environment_id])
  }
  _=>unreachable!()
 }.map_err(|_|stale())?;
    if n != 1 {
        return Err(stale());
    }
    action(&tx, &format!("catalog.{kind}.save"), &id, actor)?;
    tx.commit()?;
    Ok(json!({"id":id}))
}
async fn save(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(kind): Path<String>,
    Json(entry): Json<Entry>,
) -> AppResult<Json<Value>> {
    Ok(Json(
        st.db
            .with_conn(move |c| write(c, &kind, entry, &auth.session.identity.username))
            .await?,
    ))
}
#[derive(Deserialize)]
struct Version {
    version: i64,
}
async fn remove(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path((kind, id)): Path<(String, String)>,
    Query(v): Query<Version>,
) -> AppResult<Json<Value>> {
    let table = table(&kind)?;
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            if kind == "services" {
                mutable(&tx, &id)?;
                tx.execute(
                    "DELETE FROM project_releases WHERE service_id=? AND status='planned'",
                    [&id],
                )?;
            }
            let changes = tx
                .execute(
                    &format!("DELETE FROM {table} WHERE id=? AND version=?"),
                    params![id, v.version],
                )
                .map_err(|_| stale())?;
            if changes != 1 {
                return Err(stale());
            }
            action(
                &tx,
                &format!("catalog.{kind}.delete"),
                &id,
                &auth.session.identity.username,
            )?;
            tx.commit()?;
            Ok(Json(json!({"deleted":true})))
        })
        .await
}

pub(crate) fn check_service(
    c: &Connection,
    id: Option<&str>,
    host: &str,
    repo: &str,
    key: Option<&str>,
    action: &str,
    manifest: &str,
) -> AppResult<()> {
    if let Some(id)=id && !c.query_row("SELECT EXISTS(SELECT 1 FROM project_services WHERE id=? AND host_id=? AND repo=? AND key_id IS ? AND action=? AND manifest=?)",params![id,host,repo,key,action,manifest],|r|r.get::<_,bool>(0))?{return Err(stale())}
    Ok(())
}

#[derive(Serialize, Deserialize)]
pub(crate) struct GitApp {
    pub app_id: String,
    pub slug: String,
    pub client_id: String,
    pub client_secret: String,
    pub private_key: String,
}
impl Drop for GitApp {
    fn drop(&mut self) {
        self.private_key.zeroize();
        self.client_secret.zeroize();
    }
}
const AAD: &[u8] = b"opslink:github-app:registration:v1";
fn origin() -> String {
    env("OPSLINK_PUBLIC_URL")
        .unwrap_or_default()
        .trim_end_matches('/')
        .to_owned()
}
pub(crate) async fn github_settings(st: &AppState) -> AppResult<Option<GitApp>> {
    if let Some(app_id) = env("OPSLINK_GITHUB_APP_ID") {
        let field = |name: &str| {
            env(&format!("OPSLINK_GITHUB_APP_{name}"))
                .ok_or_else(|| bad("请检查独立 GitHub App 配置"))
        };
        return Ok(Some(GitApp {
            app_id,
            slug: field("SLUG")?,
            client_id: field("CLIENT_ID")?,
            client_secret: field("CLIENT_SECRET")?,
            private_key: field("PRIVATE_KEY")?,
        }));
    }
    let secret = st
        .db
        .with_conn(|c| {
            Ok(c.query_row(
                "SELECT secret FROM github_registration WHERE id=1",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?)
        })
        .await?;
    match secret {
        None => Ok(None),
        Some(secret) => Ok(Some(serde_json::from_str(
            st.vault.decrypt(AAD, &secret).await?.as_str(),
        )?)),
    }
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct NewApp {
    organization: String,
}
fn registration(origin: &str, org: &str, state: &str) -> AppResult<Value> {
    if !origin.starts_with("https://") {
        return Err(bad("请先在 opslink.toml 中设置 HTTPS server.public_url"));
    }
    if org.len() > 39
        || !org.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        || org.starts_with('-')
        || org.ends_with('-')
    {
        return Err(bad("组织名格式无效"));
    }
    let root = if org.is_empty() {
        "settings".to_owned()
    } else {
        format!("organizations/{org}/settings")
    };
    Ok(
        json!({"url":format!("https://github.com/{root}/apps/new?state={state}"),
 "manifest":{"name":format!("OpsLink-{}",&Uuid::new_v4().to_string()[..8]),"url":origin,"public":false,
 "redirect_url":format!("{origin}/api/v1/projects/github/manifest/callback"),
 "callback_urls":[format!("{origin}/api/v1/projects/github/callback")],
 "hook_attributes":{"active":false,"url":format!("{origin}/api/v1/projects/github/webhook")},"default_permissions":{"contents":"read","metadata":"read","checks":"read"},"default_events":[]}}),
    )
}
fn begin_registration(c: &Connection, session: &str, state: &str) -> AppResult<()> {
    let digest = crate::security::auth::hash_session_token(state);
    c.execute(
        "DELETE FROM github_registration_flows WHERE expires<=unixepoch()",
        [],
    )?;
    c.execute("INSERT OR REPLACE INTO github_registration_flows(digest,session,expires) VALUES(?,?,unixepoch()+600)",params![digest,session])?;
    Ok(())
}
fn consume_registration(c: &Connection, session: &str, state: &str) -> AppResult<()> {
    let digest = crate::security::auth::hash_session_token(state);
    let removed=c.execute("DELETE FROM github_registration_flows WHERE digest=? AND session=? AND expires>unixepoch()",params![digest,session])?;
    if removed != 1 {
        return Err(stale());
    }
    Ok(())
}
async fn manifest(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<NewApp>,
) -> AppResult<Json<Value>> {
    if github_settings(&st).await?.is_some() {
        return Err(stale());
    }
    let state = Uuid::new_v4().simple().to_string() + &Uuid::new_v4().simple().to_string();
    let body = registration(&origin(), req.organization.trim(), &state)?;
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            crate::api::control::verify_session(&tx, &auth)?;
            begin_registration(&tx, &auth.session.token_hash, &state)?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    Ok(Json(body))
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Conversion {
    code: String,
    state: String,
}
// A browser can edit the manifest before forwarding it to GitHub. Only accept
// the read-only repository permissions requested by this registration flow.
fn registration_permissions(granted: &std::collections::HashMap<String, String>) -> bool {
    ["contents", "checks"].iter().all(|key| granted.get(*key).is_some_and(|v| v == "read"))
        && granted.iter().all(|(key, v)| {
            matches!(key.as_str(), "contents" | "checks" | "metadata") && v == "read"
        })
}

fn record_registration(c: &Connection, auth: &UnlockedAuth, secret: &str, slug: &str) -> AppResult<()> {
    let tx = c.unchecked_transaction()?;
    crate::api::control::verify_session(&tx, auth)?;
    tx.execute("INSERT INTO github_registration(id,secret) VALUES(1,?)", [secret])
        .map_err(|_| stale())?;
    action(&tx, "github.register", slug, &auth.session.identity.username)?;
    tx.commit()?;
    Ok(())
}

async fn register(st: &AppState, auth: UnlockedAuth, query: Conversion) -> AppResult<()> {
    if !(16..=128).contains(&query.code.len())
        || !query
            .code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || query.state.len() != 64
    {
        return Err(stale());
    }
    let current = auth.clone();
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            crate::api::control::verify_session(&tx, &current)?;
            consume_registration(&tx, &current.session.token_hash, &query.state)?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    if github_settings(st).await?.is_some() {
        return Err(stale());
    }
    let fail = || bad("GitHub App 注册失败，请重新发起");
    let resp = crate::security::proxy::apply_to_builder_async(
        &st,
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(18))
            .user_agent("OpsLink"),
        crate::security::proxy::ProxyScope::Github,
    )
    .await
    .map_err(|_| fail())?
    .build()
    .map_err(|_| fail())?
        .post(format!(
            "https://api.github.com/app-manifests/{}/conversions",
            query.code
        ))
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|_| fail())?;
    if !resp.status().is_success() {
        return Err(fail());
    }
    #[derive(Deserialize)]
    struct Registered {
        id: u64,
        slug: String,
        client_id: String,
        client_secret: String,
        pem: String,
        permissions: std::collections::HashMap<String, String>,
    }
    let data = resp.json::<Registered>().await.map_err(|_| fail())?;
    if !registration_permissions(&data.permissions)
        || data.pem.is_empty()
        || data.client_secret.is_empty()
        || data.client_id.is_empty()
    {
        return Err(fail());
    }
    let app = GitApp {
        app_id: data.id.to_string(),
        slug: data.slug,
        client_id: data.client_id,
        client_secret: data.client_secret,
        private_key: data.pem,
    };
    if !auth.session.identity.unlocked(st).await {
        return Err(stale());
    }
    let secret = st
        .vault
        .encrypt(AAD, Zeroizing::new(serde_json::to_string(&app)?).as_str())
        .await?;
    st.db.with_conn(move |c| record_registration(c, &auth, &secret, &app.slug)).await
}
async fn convert(
    State(st): State<AppState>,
    auth: Result<UnlockedAuth, AppError>,
    Query(query): Query<Conversion>,
) -> Response {
    let ok = match auth {
        Ok(auth) => register(&st, auth, query).await.is_ok(),
        Err(_) => false,
    };
    (
        [
            ("Cache-Control", "no-store"),
            ("Referrer-Policy", "no-referrer"),
        ],
        Redirect::to(if ok {
            "/#github=created"
        } else {
            "/#github=create_failed"
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests;
