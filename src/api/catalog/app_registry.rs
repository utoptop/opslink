//! A registration is a credential source, not a workspace grant. Never try a
//! different signing key after an ID, version or vault authentication failure.
use super::*;
use crate::api::{control::verify_session, projects::github_sign_jwt};
use axum::extract::rejection::JsonRejection;
use std::collections::BTreeMap;

fn valid_id(id: &str) -> bool {
    id.parse::<i64>()
        .is_ok_and(|n| n > 0 && n.to_string() == id)
}
fn valid_slug(slug: &str) -> bool {
    (1..=100).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}
fn app_aad(id: &str) -> String {
    format!("opslink:github-app:registration:v2:{id}")
}
pub(crate) fn hook_aad(id: &str) -> String {
    format!("opslink:github-app:hook:v2:{id}")
}

fn no_access() -> AppError {
    crate::security::identity::denied()
}
pub(crate) fn require_app_owner(c: &Connection, app_id: &str, username: &str) -> AppResult<()> {
    if !c
        .prepare_cached(
            "SELECT 1 FROM users u LEFT JOIN github_apps a ON a.app_id=?1
        WHERE u.username=?2 AND u.disabled=0 AND u.role='admin'
        AND NOT EXISTS(SELECT 1 FROM ws_subaccounts WHERE username=u.username)
        AND (a.app_id IS NULL OR a.creator=u.username)",
        )?
        .exists(params![app_id, username])?
    {
        return Err(no_access());
    }
    Ok(())
}
pub(crate) fn app_generation(c: &Connection, id: &str) -> AppResult<i64> {
    Ok(c.query_row(
        "SELECT version FROM github_apps WHERE app_id=?",
        [id],
        |r| r.get(0),
    )
    .optional()?
    .unwrap_or(0))
}
fn legacy_info(app: &GitApp) -> Value {
    let source = if env("OPSLINK_GITHUB_APP_ID").is_some() {
        "file"
    } else {
        "legacy"
    };
    json!({"app_id":app.app_id,"slug":app.slug,"client_id":app.client_id,
        "source":source,"visibility":"unknown","permissions":{},"version":0,
        "webhook_configured":false,"install_url":format!("https://github.com/apps/{}/installations/new",app.slug)})
}
pub(crate) async fn app_list(st: &AppState) -> AppResult<Vec<Value>> {
    list_visible(st, None).await
}
pub(crate) async fn apps_for(st: &AppState, username: &str) -> AppResult<Vec<Value>> {
    list_visible(st, Some(username.to_owned())).await
}
async fn list_visible(st: &AppState, username: Option<String>) -> AppResult<Vec<Value>> {
    let legacy = github_settings(st).await?;
    st.db.with_conn(move |c| {
        let mut result=Vec::new();
        if let Some(app)=legacy {
            if username.as_deref().is_none_or(|u| require_app_owner(c,&app.app_id,u).is_ok()) {
                result.push(legacy_info(&app));
            }
        }
        let mut stmt=c.prepare_cached("SELECT app_id,slug,client_id,visibility,permissions,webhook_configured,version,updated
            FROM github_apps WHERE ?1 IS NULL OR creator=?1 ORDER BY updated DESC,app_id")?;
        let mut rows=stmt.query([&username])?;
        while let Some(row)=rows.next()? {
            let id:String=row.get(0)?;
            if let Some(user)=&username { require_app_owner(c,&id,user)?; }
            let slug:String=row.get(1)?;
            if result.iter().any(|v| v["app_id"]==id) {return Err(stale())}
            result.push(json!({"app_id":id, "slug":slug, "client_id":row.get::<_,String>(2)?,
                "visibility":row.get::<_,String>(3)?,"permissions":serde_json::from_str::<Value>(&row.get::<_,String>(4)?)?,
                "webhook_configured":row.get::<_,bool>(5)?,"version":row.get::<_,i64>(6)?,
                "updated":row.get::<_,i64>(7)?,"source":"vault",
                "install_url":format!("https://github.com/apps/{slug}/installations/new")}));
        }
        Ok(result)
    }).await
}
async fn encrypted_entry(st: &AppState, id: &str) -> AppResult<Option<(String, String, String)>> {
    if !valid_id(id) {
        return Err(no_access());
    }
    let key = id.to_string();
    st.db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT secret,client_id,slug FROM github_apps WHERE app_id=?",
                [&key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?)
        })
        .await
}
pub(crate) async fn github_app(st: &AppState, id: &str) -> AppResult<GitApp> {
    if let Some((secret, client, slug)) = encrypted_entry(st, id).await? {
        if env("OPSLINK_GITHUB_APP_ID").as_deref() == Some(id) {
            return Err(stale());
        }
        let plaintext = st.vault.decrypt(app_aad(id).as_bytes(), &secret).await?;
        let mut app: GitApp = serde_json::from_str(&plaintext).map_err(|_| stale())?;
        if app.app_id != id || app.client_id != client || !valid_slug(&slug) {
            return Err(stale());
        }
        app.slug = slug;
        return Ok(app);
    }
    github_settings(st)
        .await?
        .filter(|a| a.app_id == id)
        .ok_or_else(no_access)
}
pub(crate) async fn select_app(
    st: &AppState,
    username: &str,
    id: Option<&str>,
) -> AppResult<Option<GitApp>> {
    let chosen = if let Some(id) = id {
        let key = id.to_owned();
        let actor = username.to_owned();
        st.db
            .with_conn(move |c| require_app_owner(c, &key, &actor))
            .await?;
        id.to_owned()
    } else {
        let list = apps_for(st, username).await?;
        if list.is_empty() || (list.len() > 1 && list[0]["source"] == "vault") {
            return Ok(None);
        }
        list[0]["app_id"].as_str().ok_or_else(stale)?.to_owned()
    };
    github_app(st, &chosen).await.map(Some)
}
// This check also runs when the vault is locked. Keep the exact v28
// fingerprint algorithm for legacy grants, and bind v2 to its registration.
pub(crate) async fn app_fingerprint(st: &AppState, id: &str) -> AppResult<String> {
    if let Some((cipher, _, _)) = encrypted_entry(st, id).await? {
        if env("OPSLINK_GITHUB_APP_ID").as_deref() == Some(id) {
            return Err(stale());
        }
        let mut h = blake3::Hasher::new();
        h.update(app_aad(id).as_bytes()).update(cipher.as_bytes());
        return Ok(h.finalize().to_hex().to_string());
    }
    let material = if let Some(app_id) = env("OPSLINK_GITHUB_APP_ID") {
        if app_id != id {
            return Err(no_access());
        }
        let pk = Zeroizing::new(env("OPSLINK_GITHUB_APP_PRIVATE_KEY").ok_or_else(no_access)?);
        json!([
            "env",
            app_id,
            env("OPSLINK_GITHUB_APP_SLUG").unwrap_or_default(),
            env("OPSLINK_GITHUB_APP_CLIENT_ID").unwrap_or_default(),
            blake3::hash(pk.as_bytes()).to_hex().to_string()
        ])
        .to_string()
    } else {
        st.db
            .with_conn(|c| {
                c.query_row(
                    "SELECT secret FROM github_registration WHERE id=1",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .ok_or_else(no_access)
            })
            .await?
    };
    Ok(blake3::hash(material.as_bytes()).to_hex().to_string())
}

type Permissions = BTreeMap<String, String>;
#[derive(Deserialize)]
struct Profile {
    id: u64,
    client_id: Option<String>,
    slug: String,
    permissions: Permissions,
}
async fn client(st: &AppState, app: &GitApp) -> AppResult<reqwest::Client> {
    let jwt = github_sign_jwt(
        &app.client_id,
        &app.private_key,
        chrono::Utc::now().timestamp(),
    )?;
    let mut headers = reqwest::header::HeaderMap::new();
    let mut auth = reqwest::header::HeaderValue::from_str(&format!("Bearer {}", jwt.as_str()))
        .map_err(|_| no_access())?;
    auth.set_sensitive(true);
    headers.insert(reqwest::header::AUTHORIZATION, auth);
    headers.insert(
        reqwest::header::ACCEPT,
        reqwest::header::HeaderValue::from_static("application/vnd.github+json"),
    );
    crate::security::proxy::apply_to_builder_async(
        st,
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .default_headers(headers)
            .user_agent("OpsLink"),
        crate::security::proxy::ProxyScope::Github,
    )
    .await?
    .build()
    .map_err(|_| upstream())
}
fn upstream() -> AppError {
    AppError::Upstream("GitHub App 校验失败，请检查 App ID、Client ID、私钥和网络连接".into())
}
async fn inspect(st: &AppState, app: &GitApp) -> AppResult<Profile> {
    let response = client(st, app)
        .await?
        .get("https://api.github.com/app")
        .send()
        .await
        .map_err(|_| upstream())?;
    if !response.status().is_success() {
        return Err(upstream());
    }
    let profile = response.json::<Profile>().await.map_err(|_| upstream())?;
    if app.app_id != profile.id.to_string()
        || profile
            .client_id
            .as_ref()
            .is_some_and(|v| v != &app.client_id)
        || !valid_slug(&profile.slug)
    {
        return Err(no_access());
    }
    Ok(profile)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Import {
    app_id: String,
    client_id: String,
    client_secret: String,
    private_key: String,
    webhook_secret: Option<String>,
    visibility: String,
    version: Option<i64>,
}
impl Drop for Import {
    fn drop(&mut self) {
        self.client_secret.zeroize();
        self.private_key.zeroize();
        self.webhook_secret.zeroize();
    }
}
fn independent(app: &GitApp) -> AppResult<()> {
    if !valid_id(&app.app_id)
        || !(1..=128).contains(&app.client_id.len())
        || !app
            .client_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || !(1..=256).contains(&app.client_secret.len())
        || !app.client_secret.bytes().all(|b| b.is_ascii_graphic())
        || !(1..=8192).contains(&app.private_key.len())
    {
        return Err(bad("GitHub App 参数无效"));
    }
    for prefix in ["OPSLINK_GITHUB_SSO", "OPSLINK_GITHUB", "OPSLINK_GITHUB_APP"] {
        if env(&format!("{prefix}_CLIENT_ID")).as_deref() == Some(&app.client_id)
            || env(&format!("{prefix}_CLIENT_SECRET")).as_deref() == Some(&app.client_secret)
        {
            return Err(bad("GitHub App、资源 OAuth、登录应用必须使用独立凭据"));
        }
    }
    Ok(())
}
struct Encrypted {
    secret: String,
    hook: Option<String>,
    hook_fp: Option<String>,
}
async fn protect(st: &AppState, app: &GitApp, webhook: Option<&str>) -> AppResult<Encrypted> {
    let clear = Zeroizing::new(serde_json::to_string(app)?);
    let secret = st
        .vault
        .encrypt(app_aad(&app.app_id).as_bytes(), &clear)
        .await?;
    let Some(value) = webhook else {
        return Ok(Encrypted {
            secret,
            hook: None,
            hook_fp: None,
        });
    };
    if !(32..=128).contains(&value.len())
        || !value.bytes().all(|b| b.is_ascii_graphic())
        || value == app.client_secret
        || ["github_pat_", "ghp_", "ghs_", "ghu_", "gho_", "ghr_"]
            .iter()
            .any(|p| value.starts_with(p))
    {
        return Err(bad("请使用独立的 32–128 位随机 Webhook Secret"));
    }
    let master = st.vault.copy_key().await?;
    let mut h = blake3::Hasher::new_keyed(&master);
    h.update(b"opslink:github-webhook-fingerprint:v1\0")
        .update(value.as_bytes());
    let hook = st
        .vault
        .encrypt(hook_aad(&app.app_id).as_bytes(), value)
        .await?;
    Ok(Encrypted {
        secret,
        hook: Some(hook),
        hook_fp: Some(h.finalize().to_hex().to_string()),
    })
}
struct Record {
    id: String,
    slug: String,
    client_id: String,
    visibility: String,
    permissions: String,
    protected: Encrypted,
    version: Option<i64>,
}
fn record_registration(c: &Connection, auth: &UnlockedAuth, row: &Record) -> AppResult<()> {
    let tx = c.unchecked_transaction()?;
    verify_session(&tx, auth)?;
    let actor = &auth.session.identity.username;
    let p = &row.protected;
    if let Some(fp) = &p.hook_fp {
        if tx
            .prepare("SELECT 1 FROM github_webhooks WHERE secret_fingerprint=?")?
            .exists([fp])?
        {
            return Err(bad("请为每个 GitHub App 和账户配置独立的 Webhook Secret"));
        }
    }
    let operation = if let Some(version) = row.version {
        require_app_owner(&tx, &row.id, actor)?;
        let count=tx.execute("UPDATE github_apps SET slug=?,permissions=?,secret=?,webhook_cipher=?,webhook_fingerprint=?,
            webhook_configured=?,version=version+1,updated=unixepoch()
            WHERE app_id=? AND version=? AND client_id=? AND creator=? AND visibility=? AND (webhook_configured=0 OR ?)",
            params![row.slug,row.permissions,p.secret,p.hook,p.hook_fp,p.hook.is_some(),row.id,version,row.client_id,actor,row.visibility,p.hook.is_some()]).map_err(|_|stale())?;
        if count != 1 {
            return Err(stale());
        }
        "github.app.rotate"
    } else {
        tx.execute("INSERT INTO github_apps(app_id,slug,client_id,creator,visibility,permissions,secret,webhook_cipher,webhook_fingerprint,webhook_configured)
            VALUES(?,?,?,?,?,?,?,?,?,?)",params![row.id,row.slug,row.client_id,actor,row.visibility,row.permissions,p.secret,p.hook,p.hook_fp,p.hook.is_some()]).map_err(|_|stale())?;
        "github.register"
    };
    action(&tx, operation, &row.id, actor)?;
    tx.commit()?;
    Ok(())
}
pub(super) async fn save(
    st: &AppState,
    auth: UnlockedAuth,
    app: GitApp,
    permissions: Permissions,
    visibility: String,
    hook: Option<Zeroizing<String>>,
    version: Option<i64>,
) -> AppResult<()> {
    independent(&app)?;
    if !valid_slug(&app.slug) || !matches!(visibility.as_str(), "private" | "public") {
        return Err(bad("应用信息无效"));
    }
    if github_settings(st).await?.is_some_and(|a| {
        a.app_id == app.app_id
            || a.client_id == app.client_id
            || a.client_secret == app.client_secret
    }) {
        return Err(stale());
    }
    let protected = protect(st, &app, hook.as_deref().map(String::as_str)).await?;
    let row = Record {
        id: app.app_id.clone(),
        slug: app.slug.clone(),
        client_id: app.client_id.clone(),
        visibility,
        permissions: serde_json::to_string(&permissions)?,
        protected,
        version,
    };
    if !auth.session.identity.unlocked(st).await {
        return Err(stale());
    }
    st.db
        .with_conn(move |c| record_registration(c, &auth, &row))
        .await
}
pub(super) async fn import(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    body: Result<Json<Import>, JsonRejection>,
) -> AppResult<Json<Value>> {
    let Json(mut req) = body.map_err(|_| bad("GitHub App 参数无效"))?;
    let mut app = GitApp {
        app_id: req.app_id.clone(),
        slug: String::new(),
        client_id: req.client_id.clone(),
        client_secret: std::mem::take(&mut req.client_secret),
        private_key: std::mem::take(&mut req.private_key),
    };
    independent(&app)?;
    let profile = inspect(&st, &app).await?;
    app.slug = profile.slug;
    save(
        &st,
        auth,
        app,
        profile.permissions,
        req.visibility.clone(),
        req.webhook_secret.take().map(Zeroizing::new),
        req.version,
    )
    .await?;
    Ok(Json(
        json!({"app_id":req.app_id,"version":req.version.unwrap_or(0)+1}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Verify {
    app_id: String,
}
pub(super) async fn verify(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<Verify>,
) -> AppResult<Json<Value>> {
    let id = req.app_id;
    let key = id.clone();
    let version = st.db.with_conn(move |c| app_generation(c, &key)).await?;
    let app = select_app(&st, &auth.session.identity.username, Some(&id))
        .await?
        .ok_or_else(no_access)?;
    let profile = inspect(&st, &app).await?;
    let permissions = serde_json::to_string(&profile.permissions)?;
    let slug = profile.slug.clone();
    let changed=st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        verify_session(&tx,&auth)?;
        require_app_owner(&tx,&id,&auth.session.identity.username)?;
        if app_generation(&tx,&id)?!=version {return Err(stale())}
        let changed=if version>0{
            tx.execute("UPDATE github_apps SET slug=?1,permissions=?2,version=version+1,updated=unixepoch()
                WHERE app_id=?3 AND (slug<>?1 OR permissions<>?2)",params![slug,permissions,id])?==1
        }else{false};
        action(&tx,if changed{"github.app.changed"}else{"github.app.verify"},&id,&auth.session.identity.username)?;
        tx.commit()?;
        Ok(changed)
    }).await?;
    Ok(Json(
        json!({"permissions":profile.permissions,"slug":profile.slug,"changed":changed}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Uninstall {
    app_id: String,
    account_id: String,
    installation_id: i64,
    version: i64,
    confirm: String,
}
pub(super) async fn uninstall(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<Uninstall>,
) -> AppResult<Json<Value>> {
    use crate::api::{
        client_api::github::suspend_account, workspaces::integrations::require_github_owner,
    };
    if req.installation_id <= 0 || req.confirm != format!("{}/{}", req.app_id, req.installation_id)
    {
        return Err(bad("请确认 GitHub App ID 和安装 ID"));
    }
    let id = req.app_id.clone();
    let generation = st.db.with_conn(move |c| app_generation(c, &id)).await?;
    let app = select_app(&st, &auth.session.identity.username, Some(&req.app_id))
        .await?
        .ok_or_else(no_access)?;
    let client = client(&st, &app).await?;
    let url = format!(
        "https://api.github.com/app/installations/{}",
        req.installation_id
    );
    let account = req.account_id.clone();
    let actor = auth.session.identity.username.clone();
    // Disable the exact local binding before the irreversible upstream call.
    // An uncertain outcome stays disabled and must be verified by the owner.
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        verify_session(&tx,&auth)?;
        let username=&auth.session.identity.username;
        require_github_owner(&tx,&req.account_id,username)?;
        require_app_owner(&tx,&req.app_id,username)?;
        if app_generation(&tx,&req.app_id)?!=generation ||
           !tx.prepare("SELECT 1 FROM github_account_meta m JOIN project_keys k ON k.id=m.account_id
             WHERE m.account_id=? AND m.app_id=? AND m.installation_id=? AND m.auth_kind='github_app'
             AND k.version=? AND m.disabled_at IS NULL")?.exists(params![req.account_id,req.app_id,req.installation_id,req.version])? {
            return Err(stale())
        }
        suspend_account(&tx,&req.account_id,username)?;
        action(&tx,"github.app.uninstall.request",&req.account_id,username)?;
        tx.commit()?;
        Ok(())
    }).await?;
    crate::api::projects::github_forget_tokens(&st, &account).await;
    let done = client
        .delete(url)
        .send()
        .await
        .is_ok_and(|response| response.status() == reqwest::StatusCode::NO_CONTENT);
    st.db.with_conn(move|c|{
        c.execute("INSERT INTO jobs(kind,target,actor,finished,status) VALUES('github.app.uninstall',?,?,unixepoch(),?)",
            params![account,actor,if done{"success"}else{"failed"}])?;
        Ok(())
    }).await?;
    if !done {
        return Err(AppError::Upstream(
            "本地已停用，GitHub 未确认卸载。请在 GitHub 检查安装状态，避免重复操作".into(),
        ));
    }
    Ok(Json(json!({"uninstalled":true})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        db::Database,
        security::{auth::AuthSession, identity::Identity},
    };

    fn registration(id: &str, version: Option<i64>) -> Record {
        Record {
            id: id.to_string(),
            slug: format!("app-{id}"),
            client_id: format!("client-{id}"),
            visibility: "private".into(),
            permissions: "{}".into(),
            version,
            protected: Encrypted {
                secret: format!("cipher-{id}-{version:?}"),
                hook: None,
                hook_fp: None,
            },
        }
    }
    #[tokio::test]
    async fn github_registration_rechecks_session_and_isolates_rotation() -> AppResult<()> {
        Database::open_in_memory()?.with_conn(|c| {
            c.execute_batch("INSERT INTO users(username,role,password) VALUES('owner','admin',''),('other','admin','');
                INSERT INTO sessions(token_hash,created_at,last_seen_at,expires_at) VALUES('session','0','0','3000-01-01');
                INSERT INTO identities(token,username,grant_epoch) VALUES('session','owner','epoch')")?;
            let auth=UnlockedAuth{session:AuthSession{token_hash:"session".into(),identity:Identity{
                username:"owner".into(),role:"admin".into(),grant:Some("epoch".into())}}};
            let insert=||record_registration(c,&auth,&registration("33",None));
            c.execute("UPDATE users SET role='viewer' WHERE username='owner'",[])?;
            assert!(insert().is_err());
            c.execute("UPDATE users SET role='admin'",[])?;
            c.execute("UPDATE identities SET grant_epoch='changed'",[])?;
            assert!(insert().is_err());
            c.execute("UPDATE identities SET grant_epoch='epoch'",[])?;
            insert()?;
            assert!(insert().is_err());
            record_registration(c,&auth,&registration("44",None))?;
            assert!(require_app_owner(c,"33","other").is_err());
            assert!(require_app_owner(c,"44","owner").is_ok());
            c.execute_batch("INSERT INTO project_keys(id,kind,label,ciphertext) VALUES
                ('app-33-42-a','github','a','s'),('app-44-42-b','github','b','t');
                INSERT INTO github_account_meta(account_id,auth_kind,app_id,installation_id) VALUES
                ('app-33-42-a','github_app','33',42),('app-44-42-b','github_app','44',42);
                INSERT INTO access_key_github_grants(key_kind,key_id,account_id,sealed)
                SELECT 'client','key-1',id,'sealed' FROM project_keys;")?;
            let rotation=registration("33",Some(1));
            record_registration(c,&auth,&rotation)?;
            assert!(record_registration(c,&auth,&rotation).is_err());
            assert_eq!(app_generation(c,"33")?,2);
            assert_eq!(app_generation(c,"44")?,1);
            let grants=||c.query_row("SELECT count(*),sum(sealed IS NOT NULL),max(CASE WHEN sealed IS NOT NULL THEN account_id END)
                 FROM access_key_github_grants",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?)));
            assert_eq!(grants()?,(2,1,"app-44-42-b".to_owned()));
            c.execute("UPDATE github_apps SET permissions='{\"issues\":\"write\"}' WHERE app_id='33'",[])?;
            assert_eq!(grants()?,(1,1,"app-44-42-b".to_owned()));
            assert_eq!(c.query_row("SELECT account_id FROM github_account_meta WHERE disabled_at IS NOT NULL",[],|r|r.get::<_,String>(0))?,"app-33-42-a");
            Ok(())
        }).await
    }
    #[tokio::test]
    async fn github_v32_registry_migration_preserves_legacy_material() -> AppResult<()> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.db");
        Database::open_at_version(&path,32)?.with_conn(|c|{
            c.execute_batch("INSERT INTO github_registration VALUES(1,'cipher-original');
                INSERT INTO project_keys(id,kind,label,ciphertext) VALUES ('app-6-1-old','github','test','reference');
                INSERT INTO github_account_meta(account_id,auth_kind,app_id,installation_id) VALUES ('app-6-1-old','github_app','6',1);
                INSERT INTO access_key_github_grants(key_kind,key_id,account_id,sealed) VALUES ('client','test','app-6-1-old','old-seal')")?;
            Ok(())
        }).await?;
        Database::open(&path)?.with_conn(|c|{
            assert_eq!(c.query_row("SELECT secret FROM github_registration WHERE id=1",[],|r|r.get::<_,String>(0))?,"cipher-original");
            assert!(c.prepare("SELECT 1 FROM access_key_github_grants g JOIN github_account_meta m USING(account_id)
                WHERE m.app_id='6' AND m.installation_id=1 AND g.sealed='old-seal'")?.exists([])?);
            assert!(!c.prepare("SELECT 1 FROM github_apps")?.exists([])?);
            Ok(())
        }).await
    }
}
