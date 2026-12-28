//! Key management requires a Web administrator. Bearer requests cannot edit grants.
use super::*;
use crate::security::unattended;
use axum::extract::Query;

pub(super) fn minimum() -> Vec<String> {
    vec!["monitor".to_string()]
}
pub(super) fn state(r: &Value) -> Value {
    match (r["phase"].as_str(), r["status"].as_str()) {
        (Some(p), _) => json!(p),
        (_, Some("pending")) => json!("pending_approval"),
        (_, Some("expired")) => json!("timeout"),
        (_, Some("rejected")) => json!("cancelled"),
        _ => r["status"].clone(),
    }
}
pub(super) async fn for_record(st: &AppState, r: &Value) -> AppResult<AppState> {
    if r["svc"] == true {
        let host = catalog::arg(r, "host_id");
        let kid = catalog::arg(r, "key_id");
        let scoped = if let Some(account_id) = host.strip_prefix("cloud:") {
            unattended::cloud_scope(st, kid, account_id).await?
        } else {
            unattended::scope(st, kid, host).await?
        };
        if !scoped
            .vault
            .epoch()
            .await
            .is_some_and(|e| e.starts_with("svc-"))
        {
            return Err(AppError::VaultLocked);
        }
        Ok(scoped)
    } else {
        Ok(st.clone())
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Changes {
    #[serde(default)]
    password: String,
    #[serde(default)]
    otp: String,
    version: Option<i64>,
    name: Option<String>,
    scopes: Option<Vec<String>>,
    host_ids: Option<Vec<String>>,
    host_tags: Option<Vec<String>>,
    tools: Option<Vec<String>>,
    actions: Option<access::Actions>,
    priority: Option<u8>,
    days: Option<u32>,
    direct: Option<bool>,
    disabled: Option<bool>,
    #[serde(default)]
    end_overlap: bool,
    #[serde(default)]
    grace_seconds: u32,
}
impl Changes {
    fn adjusts_policy(&self) -> bool {
        self.scopes.is_some()
            || self.host_ids.is_some()
            || self.host_tags.is_some()
            || self.tools.is_some()
            || self.actions.is_some()
            || self.priority.is_some()
            || self.days.is_some()
            || self.direct.is_some()
    }
}
pub(super) async fn rotate(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(r): Json<Changes>,
) -> AppResult<Json<Value>> {
    change(st, auth, id, r, true).await
}
pub(super) async fn edit(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(r): Json<Changes>,
) -> AppResult<Json<Value>> {
    change(st, auth, id, r, false).await
}

async fn change(
    st: AppState,
    auth: UnlockedAuth,
    id: String,
    mut r: Changes,
    rotate: bool,
) -> AppResult<Json<Value>> {
    let grace = r.grace_seconds;
    let adjusts = r.adjusts_policy();
    let metadata = r.name.is_some();
    if let Some(name) = &mut r.name {
        *name = name.trim().to_owned();
    }
    if r.days.is_some_and(|days| !(1..=90).contains(&days))
        || r.name.as_ref().is_some_and(|name| {
            name.is_empty()
                || name.len() > 100
                || name.chars().any(char::is_control)
                || crate::ai::redactor::redact_sensitive(name) != *name
        })
        || (rotate && (r.disabled.is_some() || r.end_overlap))
        || grace > 3600
        || (grace > 0 && (!rotate || adjusts || metadata))
        || (!rotate && !adjusts && !metadata && r.disabled.is_none() && !r.end_overlap)
    {
        return Err(bad("Invalid key change or rotation window"));
    }

    // Emergency disable and ending a handover only narrow access. Enabling,
    // rotating or modifying other options always requires fresh factors.
    if rotate || adjusts || metadata || r.disabled == Some(false) {
        super::super::auth::factors::recheck(&st, &auth.session, r.password, &r.otp).await?;
    }
    let owner = auth.session.identity.username.clone();
    let token = rotate.then(|| {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        format!("olk_{}", URL_SAFE_NO_PAD.encode(bytes))
    });
    let hint = token.as_ref().map(|t| t[..11].to_string());
    let digest = token.as_deref().map(hash_session_token);
    let kid = id.clone();
    let (invalidate,previous_until,version,effective_tools)=st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        let k=load(&tx,&kid,true).map_err(|_|denied())?;
        crate::api::control::verify_session(&tx,&auth)?;
        if k.owner!=owner { return Err(denied()); }
        if k.profile.has_profile && (rotate || adjusts || r.disabled==Some(false)) {
            access_center::verify_admin_workspace_manage(&tx,&owner,&k.profile.workspace_id)?;
        }
        if r.version.is_some_and(|version| version!=k.access.version){return Err(stale())}
        if rotate && k.access.disabled{return Err(denied())}
        let mut scopes=r.scopes.unwrap_or_else(||k.scopes.clone());
        let mut hosts=r.host_ids.unwrap_or_else(||k.hosts.clone());
        let direct=r.direct.unwrap_or(k.direct);
        access::normalize_scopes(&mut scopes);hosts.sort();hosts.dedup();
        let mut a=k.access.clone();
        if let Some(value)=r.host_tags{a.host_tags=value;}
        let tools_provided = r.tools.is_some();
        let actions_provided = r.actions.is_some();
        if let Some(value)=r.tools{a.tools=value;}
        if !tools_provided && !a.tools.is_empty() && scopes != k.scopes {
            for s in &scopes {
                if !k.scopes.iter().any(|old| old == s) {
                    for tool_name in catalog::tools_for_scope(s) {
                        if !a.tools.iter().any(|existing| existing == tool_name) {
                            a.tools.push(tool_name.to_owned());
                        }
                    }
                }
            }
            let preview_scopes = Key {
                scopes: scopes.clone(),
                ..Key::default()
            };
            a.tools.retain(|name| catalog::allowed(&preview_scopes, name));
        }
        if let Some(value)=r.actions{a.actions=value;}
        if !actions_provided && !a.actions.is_empty() && (scopes != k.scopes || tools_provided) {
            let preview_key = Key {
                scopes: scopes.clone(),
                access: Access {
                    tools: a.tools.clone(),
                    ..Access::default()
                },
                ..Key::default()
            };
            a.actions.retain(|tool_name, _| catalog::allowed(&preview_key, tool_name));
        }
        if let Some(value)=r.priority{a.priority=value;}
        if let Some(value)=r.disabled{a.disabled=value;}
        let mut direct = direct;
        if adjusts || r.disabled==Some(false) || rotate {
            if direct {
                let check_key = Key {
                    scopes: scopes.clone(),
                    access: a.clone(),
                    ..Key::default()
                };
                if !check_key.writable() && r.direct.is_none() {
                    direct = false;
                }
            }
            a.validate(&hosts,&scopes,direct)?;
        }
        let effective_preview = Key {
            scopes: scopes.clone(),
            access: a.clone(),
            ..Key::default()
        };
        let effective_tools = if scopes!=k.scopes || a.tools!=k.access.tools {
            iam::capture(&tx, &kid, &effective_preview, Some(k.clone()))?
        } else {
            catalog::effective_tools(&k)
        };
        let invalidate=(rotate && grace==0) || r.days.is_some() || scopes!=k.scopes || hosts!=k.hosts
            || direct!=k.direct || a.disabled!=k.access.disabled || a.host_tags!=k.access.host_tags
            || a.tools!=k.access.tools || a.actions!=k.access.actions || a.priority!=k.access.priority;
        if rotate || r.end_overlap || invalidate {
            tx.execute("DELETE FROM client_previous WHERE key_id=?",[&kid])?;
        }
        if grace>0 {
            tx.execute("INSERT INTO client_previous(key_id,digest,hint,serial,valid_until)
            SELECT id,digest,hint,?,min(expires,unixepoch()+?) FROM client_keys WHERE id=?",params![a.serial,grace,kid])?;
        }
        if rotate {a.serial+=1;}
        a.version+=1;
        a.save(&tx,&kid)?;
        if invalidate {
            tx.execute("UPDATE client_keys SET generation=generation+1,scopes=?,direct=?,expires=coalesce(unixepoch()+?*86400,expires),turbo_until=NULL,turbo_epoch=NULL WHERE id=?",
                params![json!(scopes).to_string(),direct,r.days,kid])?;
            tx.execute("UPDATE project_releases SET session_hash=NULL WHERE status='planned' AND session_hash=?", [format!("client:{kid}")])?;
        }
        if hosts!=k.hosts{
            tx.execute("DELETE FROM client_targets WHERE key_id=?",[&kid])?;
            for h in hosts {
                if tx.execute("INSERT INTO client_targets SELECT ?,id FROM hosts WHERE id=?",params![kid,h])?!=1{return Err(bad("Unknown host"))}
            }
        }
        if rotate {
            tx.execute("UPDATE client_keys SET digest=?,hint=?,last_used=NULL WHERE id=?",params![digest,hint,kid])?;
            audit(&tx,&kid,&owner,if grace>0{"key.handover"}else{"key.rotate"},None,"ok")?;
        }
        if let Some(name)=r.name{
            tx.execute("UPDATE client_keys SET name=? WHERE id=?",params![name,kid])?;
            audit(&tx,&kid,&owner,"key.rename",None,"ok")?;
        }
        if let Some(disabled)=r.disabled{audit(&tx,&kid,&owner,if disabled{"key.disable"}else{"key.enable"},None,"ok")?;}
        if adjusts{audit(&tx,&kid,&owner,"key.policy",None,"ok")?;}
        if r.end_overlap{audit(&tx,&kid,&owner,"key.end_overlap",None,"ok")?;}
        if !a.disabled && (rotate || adjusts || r.disabled==Some(false)) {
            iam::check_client(&tx,&mut load(&tx,&kid,true)?)?;
        }
        let previous_until=tx.query_row("SELECT valid_until FROM client_previous WHERE key_id=? AND valid_until>unixepoch()",[&kid],|r|r.get::<_,i64>(0)).optional()?;
        tx.commit()?;
        Ok((invalidate,previous_until,a.version,effective_tools))
    }).await?;
    if invalidate {
        st.unattended.revoke(&id).await;
    }
    actions::notify();
    let mut response = json!({"id":id,"ok":true,"version":version,"previous_until":previous_until,"effective_tools":effective_tools});
    if let Some(t) = token {
        response["token"] = json!(t)
    }
    Ok(Json(response))
}
pub(super) async fn cancel_own(
    State(st): State<AppState>,
    k: Key,
    Path(rid): Path<String>,
) -> AppResult<Json<Value>> {
    cancel_request(&st, k.owner.clone(), rid, Some(k)).await
}
pub(super) async fn cancel(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    cancel_request(&st, auth.session.identity.username, id, None).await
}
async fn cancel_request(
    st: &AppState,
    owner: String,
    id: String,
    client: Option<Key>,
) -> AppResult<Json<Value>> {
    st.db.with_conn(move |c|{
        let tx=c.unchecked_transaction()?;
        let (target,kid,host,tool):(String,String,String,String)=tx.query_row(
            "SELECT r.id,r.key_id,r.host_id,r.tool FROM client_requests r JOIN client_keys k ON k.id=r.key_id
             WHERE k.owner=?1 AND ((?3 IS NULL AND r.id=?2) OR (r.key_id=?3 AND r.request_id=?2))",
            params![owner,id,client.as_ref().map(|k| &k.id)],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?.ok_or_else(stale)?;
        if let Some(k)=client{
            let current=current(&tx,&kid,k.generation,k.serial)?;
            if !current.target_allowed(&tool, &host) || k.generation!=current.generation || !catalog::allowed(&current,&tool){return Err(denied())}
        }
        if tx.execute("UPDATE client_requests SET status='rejected',phase='cancelled',finished=unixepoch(),payload='' WHERE id=? AND (status='pending' OR (status='running' AND phase='queued'))",[target])?!=1{return Err(stale())}
        audit(&tx,&kid,&owner,&tool,Some(&host),"cancelled")?;tx.commit()?;Ok(())
    }).await?;
    actions::notify();
    Ok(Json(json!({"status":"cancelled"})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    stream: String,
    #[serde(default)]
    offset: usize,
    limit: Option<usize>,
}
pub(super) async fn output(
    State(st): State<AppState>,
    k: Key,
    Path(rid): Path<String>,
    Query(page): Query<Page>,
) -> AppResult<Json<Value>> {
    let limit = page.limit.unwrap_or(2048);
    if !matches!(page.stream.as_str(), "stdout" | "stderr")
        || !(1..=4096).contains(&limit)
        || page.offset > 131072
    {
        return Err(bad("Invalid character range"));
    }
    let r = actions::status(&st, &k, &rid).await?;
    if r["result_locked"] == true {
        return Err(AppError::VaultLocked);
    }
    let host = catalog::arg(&r, "host_id").to_owned();
    let tool = catalog::arg(&r, "tool").to_owned();
    st.db
        .with_conn(move |c| {
            let current = current(c, &k.id, k.generation, k.serial)?;
            if current.generation != k.generation {
                return Err(unauthorized());
            }
            if !current.target_allowed(&tool, &host) || !catalog::allowed(&current, &tool) {
                return Err(denied());
            }
            audit(
                c,
                &current.id,
                &current.owner,
                "request.output",
                Some(&host),
                "ok",
            )
        })
        .await?;
    let data = r["result"][&page.stream].as_str().ok_or_else(stale)?;
    let mut chars = data.chars().skip(page.offset);
    let text: String = chars.by_ref().take(limit).collect();
    let next = chars.next().map(|_| page.offset + limit);
    Ok(Json(
        json!({"stream":page.stream,"text":text,"next_offset":next,"truncated":r["result"]["truncated"],"untrusted":true}),
    ))
}
