use super::*;

pub(super) async fn write(
    st: AppState,
    a: Actor,
    w: String,
    cap: &'static str,
    f: impl FnOnce(&Connection, &Actor, &str) -> AppResult<Value> + Send + 'static,
) -> Reply {
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            require(&tx, &a, &w, cap, None)?;
            let data = f(&tx, &a, &w)?;
            tx.commit()?;
            Ok(Json(data))
        })
        .await
}
pub(super) async fn manage(
    st: AppState,
    a: Actor,
    w: String,
    cap: &'static str,
    f: impl FnOnce(&Connection, &Actor, &str) -> AppResult<Value> + Send + 'static,
) -> Reply {
    if a.session
        .as_ref()
        .is_some_and(|s| s.identity.role == "admin")
    {
        platform(&st, &a).await?;
    }
    write(st, a, w, cap, move |c, a, w| {
        iam::verify_manager_session(c, a)?;
        if !access(c, a, w)?.groups.is_empty() {
            return Err(denied());
        }
        f(c, a, w)
    })
    .await
}
fn summary(c: &Connection, a: &Actor, w: &str) -> AppResult<Value> {
    let x = access(c, a, w)?;
    let mut v=c.query_row("SELECT name,kind,organization,policy FROM ws_spaces WHERE id=?",[w],|r|Ok(json!({"id":w,"name":r.get::<_,String>(0)?,"kind":r.get::<_,String>(1)?,"organization":r.get::<_,String>(2)?,"role":x.role,"permissions":x.permissions,"policy":r.get::<_,String>(3)?})))?;
    v["organization_id"] = json!(
        c.query_row("SELECT org FROM iam_spaces WHERE ws=?", [w], |r| r
            .get::<_, String>(0))
            .optional()?
    );
    v["policy"] = serde_json::from_str(v["policy"].as_str().unwrap_or("{}"))?;
    Ok(v)
}
pub(super) async fn index(State(st): State<AppState>, a: Actor) -> Reply {
    st.db.with_conn(move|c|{
 let ids=if let Some(k)=a.name.strip_prefix("machine:"){vec![c.query_row("SELECT ws FROM ws_keys WHERE id=?",[k],|r|r.get::<_,String>(0)).optional()?.ok_or_else(invalid)?]}else{
 c.prepare("SELECT ws FROM (SELECT ws FROM ws_members WHERE username=?1 AND disabled=0
 UNION SELECT b.ws FROM iam_users u JOIN iam_team_members t ON t.user_id=u.id
 JOIN iam_team_spaces b ON b.org=t.org AND b.team_id=t.team_id WHERE u.username=?1)
 ORDER BY ws!='personal',ws")?.query_map([&a.name],|r|r.get::<_,String>(0))?.collect::<Result<Vec<_>,_>>()?};
 let mut spaces=Vec::new();
 for id in ids {
    match summary(c,&a,&id){
        Ok(v)=>spaces.push(v),
        Err(AppError::Structured{status:StatusCode::FORBIDDEN,..}) if a.session.is_some()=>{},
        Err(err)=>return Err(err),
    }
 }
 let restricted:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM ws_subaccounts WHERE username=?)",[&a.name],|r|r.get(0))?;
 Ok(Json(json!({"spaces":spaces,"username":a.name,"workspace_only":restricted||a.session.is_none(),"version":env!("CARGO_PKG_VERSION")})))
 }).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewSpace {
    name: String,
    #[serde(default)]
    organization: String,
    #[serde(default)]
    organization_id: Option<String>,
}
pub(super) async fn create(State(st): State<AppState>, a: Actor, Json(d): Json<NewSpace>) -> Reply {
    if d.organization_id.is_none()
        || a.session
            .as_ref()
            .is_some_and(|s| s.identity.role == "admin")
    {
        platform(&st, &a).await?;
    }
    st.db
        .with_conn(move |conn| {
            let tx = conn.unchecked_transaction()?;
            let c = &*tx;
            let a = &a;
            iam::verify_manager_session(c, a)?;
            if d.organization_id.is_none() {
                require(c, a, "personal", "team.manage", None)?;
            }
            let w = uid();
            let org = if d.organization.is_empty() {
                &d.name
            } else {
                &d.organization
            };
            c.execute(
                "INSERT INTO ws_spaces(id,name,kind,organization) VALUES(?,?,'team',?)",
                params![w, text(&d.name, 96)?, text(org, 96)?],
            )?;
            c.execute(
                "INSERT INTO ws_members(ws,username,role) VALUES(?,?,'owner')",
                params![w, a.name],
            )?;
            if let Some(org) = d.organization_id.as_deref() {
                iam::attach(c, &w, org, a)?;
            }
            audit(c, a, &w, "team.create", &w, "created")?;
            tx.commit()?;
            Ok(Json(json!({"id":w})))
        })
        .await
}
pub(super) async fn detail(State(st): State<AppState>, a: Actor, Path(w): Path<String>) -> Reply {
    st.db.with_conn(move|c|{
 let mut data=summary(c,&a,&w)?;
 let x=access(c,&a,&w)?;
 let mut groups=many(c,"SELECT json_object('id',id,'name',name,'project',project,'environment',environment) FROM ws_groups WHERE ws=? ORDER BY project,name",[&w])?;
 groups.retain(|g|x.group(g["id"].as_str().unwrap_or_default()));data["groups"]=json!(groups);
 for name in ["members","roles","keys","services"]{data[name]=json!([])}
 if x.permits("team.manage")&&x.groups.is_empty(){
 data["members"]=json!(many(c,"SELECT json_object('username',m.username,'disabled',json(iif(m.disabled OR u.disabled,'true','false')),'role',m.role,'group_ids',json(m.group_ids)) FROM ws_members m JOIN users u USING(username) WHERE m.ws=? ORDER BY m.username",[&w])?);
 let mut roles=many(c,"SELECT json_object('name',name,'permissions',json(permissions)) FROM ws_roles WHERE ws=?",[&w])?;
 for r in ROLES{if roles.iter().any(|v| v["name"]==**r){continue} roles.push(json!({"name":r,"permissions":permissions(c,&w,r)?}))}
 data["roles"]=json!(roles)
 }
 if x.permits("keys.manage")&&x.groups.is_empty(){
 data["services"]=json!(many(c,"SELECT json_object('id',id,'name',name,'disabled',json(iif(disabled,'true','false')),'permissions',json(permissions),'group_ids',json(group_ids)) FROM ws_services WHERE ws=? ORDER BY name",[&w])?);
 data["keys"]=json!(many(c,"SELECT json_object('id',id,'name',name,'version',version,'service_id',service_id,'hint',hint,'overlap_until',overlap_until,'expires',expires,'last_used',last_used,'last_source',last_source,'disabled',json(iif(disabled,'true','false')),'revoked',revoked,'expired',json(iif(expires<=unixepoch(),'true','false')),'permissions',json(permissions),'group_ids',json(group_ids),'host_ids',json(host_ids)) FROM ws_keys WHERE ws=? ORDER BY name",[&w])?)
 }
 Ok(Json(data))
 }).await
}
fn group_check(c: &Connection, w: &str, g: &[String]) -> AppResult<()> {
    if g.len() > 64 {
        return Err(bad("Too many groups"));
    }
    for id in g {
        if !c.query_row(
            "SELECT EXISTS(SELECT 1 FROM ws_groups WHERE ws=? AND id=?)",
            params![w, id],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(denied());
        }
    }
    Ok(())
}
fn grantable(c: &Connection, a: &Actor, w: &str, r: &str, g: &[String]) -> AppResult<()> {
    let x = access(c, a, w)?;
    if w == "personal"
        || !x.permits("team.manage")
        || !x.groups.is_empty()
        || r == "owner"
        || r == "admin" && (x.role != "owner" || !g.is_empty())
        || !permissions(c, w, r)?.iter().all(|p| x.permits(p))
    {
        return Err(denied());
    }
    group_check(c, w, g)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Member {
    pub(super) action: String,
    pub(super) username: String,
    pub(super) role: Option<String>,
    #[serde(default)]
    pub(super) group_ids: Vec<String>,
}
pub(super) async fn members(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Json(d): Json<Member>,
) -> Reply {
    manage(st, a, w, "team.manage", move |c, a, w| {
        if iam::managed(c, w)? {
            return iam::propose_member(c, w, a, d.action, d.username, d.role, d.group_ids);
        }
        apply_member(c, a, w, &d)
    })
    .await
}
pub(super) fn apply_member(c: &Connection, a: &Actor, w: &str, d: &Member) -> AppResult<Value> {
    let n = text(&d.username, 100)?;
    if n == a.name || w == "personal" {
        return Err(denied());
    }
    let existing = c
        .query_row(
            "SELECT role FROM ws_members WHERE ws=? AND username=?",
            params![w, n],
            |r| r.get::<_, String>(0),
        )
        .optional()?;
    if let Some(r) = existing.as_deref() {
        grantable(c, a, w, r, &[])?
    }
    let action = d.action.as_str();
    let mut out = json!({"ok":true});
    match action {
        "disable" | "enable" | "remove" => {
            if action == "remove" {
                c.execute(
                    "DELETE FROM ws_invites WHERE ws=? AND username=?",
                    params![w, n],
                )?;
                c.execute(
                    "DELETE FROM ws_members WHERE ws=? AND username=?",
                    params![w, n],
                )?;
            } else if c.execute(
                "UPDATE ws_members SET disabled=? WHERE ws=? AND username=?",
                params![action == "disable", w, n],
            )? == 0
            {
                return Err(conflict());
            }
        }
        "invite" | "add" | "update" => {
            if existing.is_some() != (action == "update") {
                return Err(conflict());
            }
            if !c.query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE username=? AND disabled=0)",
                [n],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(denied());
            }
            let role = d.role.as_deref().unwrap_or("viewer");
            grantable(c, a, w, role, &d.group_ids)?;
            iam::bindable(c, w, n, role)?;
            let groups = json!(d.group_ids).to_string();
            c.execute(
                "DELETE FROM ws_invites WHERE ws=? AND username=?",
                params![w, n],
            )?;
            if action == "invite" {
                let raw = token("wsi");
                c.execute(
                    "INSERT INTO ws_invites VALUES(?,?,?,?,?,?,unixepoch()+86400)",
                    params![hash_session_token(&raw), w, n, a.name, role, groups],
                )?;
                out = json!({"token":raw})
            } else {
                c.execute("INSERT INTO ws_members(ws,username,role,group_ids) VALUES(?,?,?,?) ON CONFLICT(ws,username) DO UPDATE SET role=excluded.role,group_ids=excluded.group_ids",params![w,n,role,groups])?;
            }
        }
        _ => return Err(bad("Unknown membership action")),
    }
    if matches!(action, "remove" | "disable" | "enable" | "add") {
        iam::block(c, w, n, matches!(action, "remove" | "disable"))?;
    }
    if action == "enable" {
        iam::bindable(c, w, n, existing.as_deref().ok_or_else(denied)?)?;
    }
    if matches!(action, "disable" | "remove" | "update") {
        revoke_held(c, Some(w), n, &a.name)?;
    }
    // Access (including each SSE refresh) rechecks membership. Invalidate this
    // workspace alone. A team admin must never log users out of other tenants.
    audit(
        c,
        a,
        w,
        &format!("member.{action}"),
        n,
        if matches!(action, "invite" | "add" | "update") {
            d.role.as_deref().unwrap_or("viewer")
        } else {
            "ok"
        },
    )?;
    Ok(out)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Join {
    token: String,
}
pub(super) async fn join(State(st): State<AppState>, a: Actor, Json(d): Json<Join>) -> Reply {
    if a.session.is_none() {
        return Err(denied());
    }
    st.db.with_conn(move|c|{
 let tx=c.unchecked_transaction()?;let hash=hash_session_token(&d.token);
 let (w,issuer,role,groups)=tx.query_row("SELECT ws,issuer,role,group_ids FROM ws_invites WHERE digest=? AND username=? AND expires>unixepoch()",params![hash,a.name],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?))).optional()?.ok_or_else(denied)?;
 grantable(&tx,&Actor{name:issuer,session:None,proof:None},&w,&role,&list(&groups)?)?;
 iam::bindable(&tx,&w,&a.name,&role)?;
 iam::block(&tx,&w,&a.name,false)?;
 iam::member_joined(&tx,&w,&a)?;
 if tx.execute("INSERT OR IGNORE INTO ws_members(ws,username,role,group_ids) VALUES(?,?,?,?)",params![w,a.name,role,groups])?!=1{return Err(conflict())}
 tx.execute("DELETE FROM ws_invites WHERE digest=?",[hash])?;
 audit(&tx,&a,&w,"member.join",&a.name,&role)?;tx.commit()?;Ok(Json(json!({"id":w})))
 }).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Role {
    name: String,
    permissions: Vec<String>,
}
pub(super) async fn roles(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Json(d): Json<Role>,
) -> Reply {
    manage(st, a, w, "team.manage", move |c, a, w| {
        let x = access(c, a, w)?;
        if ROLES.contains(&d.name.as_str())
            || d.permissions.is_empty()
            || !d.permissions.iter().all(|p| {
                x.permits(p)
                    && !matches!(
                        p.as_str(),
                        "team.manage" | "keys.manage" | "policy.manage" | "cloud.manage"
                    )
            })
        {
            return Err(denied());
        }
        if c.execute(
            "INSERT OR IGNORE INTO ws_roles VALUES(?,?,?)",
            params![w, text(&d.name, 64)?, json!(d.permissions).to_string()],
        )? != 1
        {
            return Err(conflict());
        }
        audit(c, a, w, "role.create", &d.name, "ok")?;
        Ok(json!({"name":d.name}))
    })
    .await
}
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Service {
    id: String,
    ids: Option<Vec<String>>,
    version: Option<i64>,
    action: String,
    name: String,
    permissions: Vec<String>,
    group_ids: Vec<String>,
    host_ids: Vec<String>,
    days: Option<i64>,
    service_id: String,
    overlap_secs: Option<i64>,
}
fn scope(c: &Connection, a: &Actor, w: &str, d: &mut Service) -> AppResult<()> {
    let x = access(c, a, w)?;
    if d.permissions.is_empty() {
        d.permissions.push("inventory.read".into())
    }
    if d.group_ids.is_empty()
        || !d
            .permissions
            .iter()
            .all(|p| SAFE.contains(&p.as_str()) && x.permits(p))
    {
        return Err(denied());
    }
    group_check(c, w, &d.group_ids)?;
    text(&d.name, 96)?;
    Ok(())
}
pub(super) async fn services(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Json(mut d): Json<Service>,
) -> Reply {
    if d.ids.is_some() || d.version.is_some() {
        return Err(bad("Unexpected key arguments"));
    }
    manage(st,a,w,"keys.manage",move|c,a,w|{
 let action=d.action.as_str();
 if matches!(action,"disable"|"enable"){
 if c.execute("UPDATE ws_services SET disabled=? WHERE ws=? AND id=?",params![action=="disable",w,d.id])?!=1{return Err(denied())}
 if action=="disable"{c.execute("UPDATE ws_keys SET disabled=1,version=version+1,previous=NULL,overlap_until=NULL WHERE ws=? AND service_id=?",params![w,d.id])?;}
 }else if matches!(action,""|"create"){
 scope(c,a,w,&mut d)?;d.id=uid();d.action="create".into();
 if c.execute("INSERT OR IGNORE INTO ws_services(ws,id,name,permissions,group_ids) VALUES(?,?,?,?,?)",params![w,d.id,d.name,json!(d.permissions).to_string(),json!(d.group_ids).to_string()])?!=1{return Err(conflict())}
 }else if matches!(action,"edit"|"update"){
 scope(c,a,w,&mut d)?;d.action="edit".into();
 let changed=c.prepare_cached("SELECT 1 FROM ws_services WHERE ws=? AND id=? AND (permissions!=? OR group_ids!=?)")?
     .exists(params![w,d.id,json!(d.permissions).to_string(),json!(d.group_ids).to_string()])?;
 if changed{
     c.execute("UPDATE ws_keys SET version=version+1,previous=NULL,overlap_until=NULL WHERE ws=? AND service_id=? AND revoked IS NULL",params![w,d.id])?;
     c.execute("UPDATE github_plans SET status='cancelled',payload='',finished_at=unixepoch()
        WHERE status='pending' AND actor IN (SELECT 'workspace:'||id FROM ws_keys WHERE ws=? AND service_id=?)",params![w,d.id])?;
 }
 if c.execute("UPDATE ws_services SET name=?,permissions=?,group_ids=? WHERE ws=? AND id=? AND disabled=0",params![d.name,json!(d.permissions).to_string(),json!(d.group_ids).to_string(),w,d.id])?!=1{return Err(denied())}
 }else{return Err(bad("Unknown service action"))}
 audit(c,a,w,&format!("service.{}",d.action),&d.id,"ok")?;Ok(json!({"id":d.id}))
 }).await
}

fn retire_keys(c: &Connection, a: &Actor, w: &str, mut ids: Vec<String>) -> AppResult<Value> {
    crate::api::client_api::cleanup_ids(&mut ids)?;
    for id in &ids {
        // Mark inactive before removal so the existing trigger also cancels
        // plans for expired credentials. Workspace audit does not cascade.
        if c.execute(
            "UPDATE ws_keys SET revoked=coalesce(revoked,unixepoch()),disabled=1,
             previous=NULL,overlap_until=NULL,version=version+1 WHERE ws=?1 AND id=?2
             AND (revoked IS NOT NULL OR expires<=unixepoch())
             AND NOT EXISTS(SELECT 1 FROM ws_plans WHERE ws=?1 AND actor='machine:'||?2 AND status='running')",
            params![w, id],
        )? != 1 {
            return Err(conflict());
        }
        c.execute("DELETE FROM ws_keys WHERE ws=? AND id=?", params![w, id])?;
        audit(c, a, w, "key.delete", id, "ok")?;
    }
    Ok(json!({"deleted":ids.len()}))
}

pub(super) async fn keys(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Json(mut d): Json<Service>,
) -> Reply {
    manage(st,a,w,"keys.manage",move|c,a,w|{
 if d.action.is_empty(){d.action="create".into()}
 if d.action=="cleanup"{
     if !d.id.is_empty() || d.version.is_some(){return Err(bad("Provide only ids for cleanup"))}
     return retire_keys(c,a,w,d.ids.unwrap_or_default())
 }
 if d.ids.is_some(){return Err(bad("Unexpected key list"))}
 if let Some(version)=d.version
     && !c.query_row("SELECT EXISTS(SELECT 1 FROM ws_keys WHERE ws=? AND id=? AND version=?)",params![w,d.id,version],|r|r.get::<_,bool>(0))?{return Err(conflict())}
 if matches!(d.action.as_str(),"rotate"|"enable")
    && !c.query_row("SELECT EXISTS(SELECT 1 FROM ws_keys k JOIN ws_services s ON s.ws=k.ws AND s.id=k.service_id WHERE k.ws=? AND k.id=? AND k.expires>unixepoch() AND s.disabled=0)",params![w,d.id],|r|r.get::<_,bool>(0))?{return Err(denied())}
 let mut out=json!({});
 match d.action.as_str(){
 "delete"=>return retire_keys(c,a,w,vec![d.id]),
 "disable"|"enable"|"revoke"=>{
 if c.execute("UPDATE ws_keys SET disabled=?,revoked=iif(?,unixepoch(),NULL),previous=NULL,overlap_until=NULL,version=version+1 WHERE ws=? AND id=? AND revoked IS NULL",params![d.action!="enable",d.action=="revoke",w,d.id])?!=1{return Err(denied())}
 },
 "rotate"=>{
 let raw=token("ows");let grace=d.overlap_secs.unwrap_or(0);
 if !(0..=86400).contains(&grace){return Err(bad("Invalid overlap"))}
 if c.execute("UPDATE ws_keys SET previous=iif(?1>0,digest,NULL),overlap_until=min(expires,unixepoch()+?1),digest=?2,hint=?3,version=version+1 WHERE ws=?4 AND id=?5 AND disabled=0 AND revoked IS NULL AND expires>unixepoch()",params![grace,hash_session_token(&raw),&raw[..10],w,d.id])?!=1{return Err(denied())}
 out["token"]=json!(raw)
 },
 "create"|"edit"=>{
 scope(c,a,w,&mut d)?;
 let days=d.days.unwrap_or(30);
 if !(1..=365).contains(&days)||d.host_ids.len()>100{return Err(bad("Invalid TTL or scope"))}
 let (p,g)=c.query_row("SELECT permissions,group_ids FROM ws_services WHERE ws=? AND id=? AND disabled=0",params![w,d.service_id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).optional()?.ok_or_else(denied)?;
 let cap=list(&p)?;let groups=list(&g)?;
 if !d.permissions.iter().all(|p|cap.contains(p))||!d.group_ids.iter().all(|g|groups.contains(g))||d.host_ids.is_empty()&&d.permissions.iter().any(|p|p=="plan.create")||!d.host_ids.is_empty()&&d.permissions.iter().any(|p|p.starts_with("cloud.")&&!matches!(p.as_str(),"cloud.read"|"cloud.write")){return Err(denied())}
 for host in &d.host_ids{
 let group=c.query_row("SELECT group_id FROM ws_resources WHERE ws=? AND external_id=? AND kind='host'",params![w,host],|r|r.get::<_,String>(0)).optional()?.ok_or_else(denied)?;
 if !d.group_ids.contains(&group){return Err(denied())}
 }
 let expires=now()+days*86400;let perms=json!(d.permissions).to_string();let groups=json!(d.group_ids).to_string();let hosts=json!(d.host_ids).to_string();
 if d.action=="create"{
 let raw=token("ows");d.id=uid();
 c.execute("INSERT INTO ws_keys(id,ws,service_id,name,hint,digest,expires,permissions,group_ids,host_ids) VALUES(?,?,?,?,?,?,?,?,?,?)",params![d.id,w,d.service_id,d.name,&raw[..10],hash_session_token(&raw),expires,perms,groups,hosts])?;
 out["token"]=json!(raw)
 }else if c.execute("UPDATE ws_keys SET name=?,permissions=?,group_ids=?,host_ids=?,expires=coalesce(?,expires),version=version+1,previous=NULL,overlap_until=NULL WHERE ws=? AND id=? AND service_id=? AND revoked IS NULL AND expires>unixepoch()",params![d.name,perms,groups,hosts,d.days.map(|_|expires),w,d.id,d.service_id])?!=1{return Err(denied())}
 },_=>return Err(bad("Unknown key action"))
 }
 if matches!(d.action.as_str(),"create"|"rotate"){
    crate::api::client_api::bind_workspace_issuer(c,w,&d.id,&a.name)?;
 }
 audit(c,a,w,&format!("key.{}",d.action),&d.id,"ok")?;out["id"]=json!(d.id);Ok(out)
 }).await
}

/// Revoke the current secret or end a handover when the departed member
/// held only the predecessor. Identity follows renames, never login reuse.
pub(crate) fn revoke_held(
    c: &Connection,
    only: Option<&str>,
    who: &str,
    by: &str,
) -> AppResult<()> {
    let mut q = c.prepare_cached(
        "SELECT k.ws,k.id,t.issuer_id IS u.id
         FROM ws_keys k JOIN iam_key_tools t ON t.key_kind='workspace' AND t.key_id=k.id
         JOIN iam_users u ON u.username=?2
         WHERE (?1 IS NULL OR k.ws=?1) AND k.revoked IS NULL AND
         (t.issuer_id=u.id OR (t.previous_issuer_id=u.id AND k.previous IS NOT NULL AND k.overlap_until>unixepoch()))"
    )?;
    let matches = q
        .query_map(params![only, who], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, bool>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (ws, id, active) in matches {
        if active {
            c.execute("UPDATE ws_keys SET revoked=unixepoch(),disabled=1,previous=NULL,overlap_until=NULL,version=version+1 WHERE ws=? AND id=?",params![ws,id])?;
        } else {
            c.execute("UPDATE ws_keys SET previous=NULL,overlap_until=NULL,version=version+1 WHERE ws=? AND id=?",params![ws,id])?;
        }
        let action = if active {
            "key.revoke"
        } else {
            "key.end_overlap"
        };
        records::append(c, by, &ws, action, &id, "issuer_access_changed")?;
    }
    Ok(())
}
