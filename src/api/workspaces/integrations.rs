//! Bind a reference from the personal administration domain into one team
//! and one group. A reference is a ceiling; it grants no MCP capability.
use super::*;
use crate::api::client_api::github::require_active_account;
use crate::security::auth::UnlockedAuth;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/{id}/integrations", get(index).post(change))
        .layer(DefaultBodyLimit::max(4096))
}

// Old installations have no owner record. They remain in the original
// platform administration domain. A missing or deleted new owner never falls
// back to a workspace member or an arbitrary user with the same login.
pub(in crate::api) fn require_github_owner(
    c: &Connection,
    account: &str,
    user: &str,
) -> AppResult<()> {
    if !c
        .prepare(
            "SELECT 1 FROM users u JOIN project_keys p ON p.id=?1 AND p.kind='github'
        LEFT JOIN iam_github_owners o ON o.account_id=p.id
        WHERE u.username=?2 AND u.disabled=0 AND u.role='admin'
        AND NOT EXISTS(SELECT 1 FROM ws_subaccounts WHERE username=u.username)
        AND (o.account_id IS NULL OR (o.captured=1 AND o.creator=u.username))",
        )?
        .exists(params![account, user])?
    {
        return Err(denied());
    }
    Ok(())
}

pub(in crate::api) fn cloud_owner(c: &Connection, account: &str, user: &str) -> AppResult<bool> {
    Ok(!c
        .prepare(
            "SELECT 1 FROM iam_cloud_owners o LEFT JOIN users u ON u.username=o.creator
        WHERE o.ws='personal' AND o.account_id=? AND
        (o.creator IS NOT ? OR u.disabled=1 OR u.role<>'admin' OR u.username IS NULL)",
        )?
        .exists(params![account, user])?)
}

fn github_group(
    c: &Connection,
    ws: &str,
    account: &str,
    write: bool,
    delete: bool,
) -> AppResult<Option<String>> {
    require_active_account(c, account)?;
    if ws == "personal" {
        return Ok(None);
    }
    let group = c
        .query_row(
            "SELECT b.group_id FROM ws_github_bindings b
         JOIN ws_groups g ON b.ws=g.ws AND b.group_id=g.id
         LEFT JOIN iam_github_owners o ON o.account_id=b.account_id
         WHERE b.ws=?1 AND b.account_id=?2 AND b.active=1 AND (?3=0 OR b.allow_write=1)
           AND (?4=0 OR b.allow_delete=1)
           AND (o.account_id IS NULL OR EXISTS(SELECT 1 FROM users u
             WHERE u.username=o.creator AND u.disabled=0 AND u.role='admin'))",
            params![ws, account, write || delete, delete],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .ok_or_else(denied)?;
    Ok(Some(group))
}

pub(in crate::api) fn require_github_binding(
    c: &Connection,
    ws: &str,
    account: &str,
    write: bool,
    delete: bool,
) -> AppResult<()> {
    github_group(c, ws, account, write, delete).map(|_| ())
}

// This checks the live authorization of an already authenticated key. Read
// the workspace from the actual key/profile; never from an operation argument.
pub(in crate::api) fn require_key_github_binding(
    c: &Connection,
    kind: &str,
    kid: &str,
    account: &str,
    write: bool,
    delete: bool,
) -> AppResult<()> {
    let ws: String = c
        .query_row(
            "SELECT workspace_id FROM access_key_profiles WHERE key_kind=? AND key_id=?",
            params![kind, kid],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(denied)?;
    let group = github_group(c, &ws, account, write, delete)?;
    let actor = match kind {
        "client" => {
            let name: String = c
                .query_row(
                    "SELECT k.owner FROM client_keys k
                JOIN users u ON u.username=k.owner LEFT JOIN client_access a ON a.key_id=k.id
                WHERE k.id=? AND k.revoked IS NULL AND k.expires>unixepoch()
                  AND u.disabled=0 AND coalesce(a.disabled,0)=0",
                    [kid],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(denied)?;
            if ws == "personal" {
                return require_github_owner(c, account, &name);
            }
            Actor {
                name,
                proof: None,
                session: None,
            }
        }
        "workspace" => {
            let digest = c
                .query_row(
                    "SELECT digest FROM ws_keys WHERE id=? AND ws=?",
                    params![kid, ws],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .ok_or_else(denied)?;
            Actor {
                name: format!("machine:{kid}"),
                proof: Some(digest),
                session: None,
            }
        }
        _ => return Err(denied()),
    };
    require(
        c,
        &actor,
        &ws,
        if write || delete {
            "github.write"
        } else {
            "github.read"
        },
        group.as_deref(),
    )
}

fn platform_session(c: &Connection, actor: &Actor) -> AppResult<()> {
    let session = actor.session.clone().ok_or_else(denied)?;
    if session.identity.username != actor.name {
        return Err(denied());
    }
    crate::api::control::verify_session(c, &UnlockedAuth { session })
}

fn manager(
    c: &Connection,
    actor: &Actor,
    ws: &str,
    kind: &str,
    group: Option<&str>,
) -> AppResult<()> {
    if ws == "personal" {
        return Err(denied());
    }
    platform_session(c, actor)?;
    let cap = if kind == "github" {
        "keys.manage"
    } else {
        "cloud.manage"
    };
    require(c, actor, "personal", cap, None)?;
    require(c, actor, ws, cap, group)?;
    require(
        c,
        actor,
        ws,
        if kind == "github" {
            "github.read"
        } else {
            "cloud.read"
        },
        group,
    )
}

async fn index(State(st): State<AppState>, actor: Actor, Path(ws): Path<String>) -> Reply {
    let unlocked = platform(&st, &actor).await.is_ok();
    st.db.with_conn(move|c|{
        let rights=access(c,&actor,&ws)?;
        let mut accounts=Vec::new();
        if ws=="personal" || actor.session.is_none() || !rights.permits("github.read") && !rights.permits("cloud.read") {
            return Err(denied());
        }
        if rights.permits("github.read") {
            let manage=unlocked && manager(c,&actor,&ws,"github",None).is_ok();
            let mut q=c.prepare(
                "SELECT p.id,p.label,b.group_id,coalesce(b.allow_write,0),coalesce(b.allow_delete,0),
                    coalesce(b.version,0),coalesce(b.active,0),m.disabled_at IS NULL AND (m.expires_at IS NULL OR m.expires_at>unixepoch())
                 FROM project_keys p LEFT JOIN github_account_meta m ON m.account_id=p.id
                 LEFT JOIN ws_github_bindings b ON b.account_id=p.id AND b.ws=?
                 WHERE p.kind='github' ORDER BY p.label")?;
            let mut rows=q.query([&ws])?;
            while let Some(row)=rows.next()? {
                let id:String=row.get(0)?;
                let group:Option<String>=row.get(2)?;
                let bound:bool=row.get(6)?;
                if bound && !group.as_deref().is_some_and(|g|rights.group(g)) {continue;}
                let can_manage=manage && require_github_owner(c,&id,&actor.name).is_ok();
                if !bound && !can_manage {continue;}
                accounts.push(json!({"kind":"github","provider":"github","account_id":id,
                    "name":row.get::<_,String>(1)?,"enabled":row.get::<_,bool>(7)?,
                    "group_id":group.filter(|_|bound),"bound":bound,"version":row.get::<_,i64>(5)?,
                    "allow_write":bound && row.get::<_,bool>(3)?,"allow_delete":bound && row.get::<_,bool>(4)?,
                    "can_manage":can_manage}));
            }
        }
        if rights.permits("cloud.read") {
            let manage=unlocked && manager(c,&actor,&ws,"cloud",None).is_ok();
            let mut q=c.prepare(
                "SELECT a.id,a.name,a.provider,a.version,a.group_id,s.target_group_id,coalesce(s.allow_write,0),
                    a.enabled AND (a.expires IS NULL OR a.expires>unixepoch())
                 FROM ws_cloud_accounts a LEFT JOIN ws_cloud_shares s
                  ON s.owner_ws=a.ws AND s.account_id=a.id AND s.target_ws=?
                 WHERE a.ws='personal' ORDER BY a.name")?;
            let mut rows=q.query([&ws])?;
            while let Some(row)=rows.next()? {
                let id:String=row.get(0)?;
                let group:Option<String>=row.get(5)?;
                if group.as_deref().is_some_and(|g|!rights.group(g)) {continue;}
                let can_manage=manage && cloud_owner(c,&id,&actor.name)?
                    && require(c,&actor,"personal","cloud.manage",Some(&row.get::<_,String>(4)?)).is_ok();
                if group.is_none() && !can_manage {continue;}
                accounts.push(json!({"kind":"cloud","provider":row.get::<_,String>(2)?,
                    "account_id":id,"name":row.get::<_,String>(1)?,"version":row.get::<_,i64>(3)?,
                    "enabled":row.get::<_,bool>(7)?,"bound":group.is_some(),"group_id":group,
                    "allow_write":row.get::<_,bool>(6)?,"allow_delete":false,"can_manage":can_manage}));
            }
        }
        Ok(Json(json!({"workspace_id":ws,"accounts":accounts})))
    }).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    action: String,
    kind: String,
    account_id: String,
    group_id: String,
    #[serde(default)]
    allow_write: bool,
    #[serde(default)]
    allow_delete: bool,
    version: i64,
}

async fn change(
    State(st): State<AppState>,
    actor: Actor,
    Path(ws): Path<String>,
    Json(input): Json<Change>,
) -> Reply {
    platform(&st, &actor).await?;
    st.db
        .with_conn(move |c| apply(c, &actor, &ws, input))
        .await?;
    Ok(Json(json!({"ok":true})))
}

fn apply(c: &Connection, actor: &Actor, ws: &str, input: Change) -> AppResult<()> {
    let bind = match input.action.as_str() {
        "bind" => true,
        "unbind" => false,
        _ => return Err(bad("Invalid binding action")),
    };
    let github = match input.kind.as_str() {
        "github" => true,
        "cloud" => false,
        _ => return Err(bad("Invalid integration kind")),
    };
    if input.allow_delete && (!github || !input.allow_write) {
        return Err(denied());
    }
    let id = text(&input.account_id, 160)?;
    let group = text(&input.group_id, 160)?;
    let tx = c.unchecked_transaction()?;
    manager(&tx, actor, ws, &input.kind, Some(group))?;
    if !tx
        .prepare("SELECT 1 FROM ws_groups WHERE ws=? AND id=?")?
        .exists(params![ws, group])?
    {
        return Err(denied());
    }
    if bind && input.allow_write {
        require(
            &tx,
            actor,
            ws,
            if github {
                "github.write"
            } else {
                "cloud.write"
            },
            Some(group),
        )?;
    }
    if github {
        require_github_owner(&tx, id, &actor.name)?;
        if bind {
            require_active_account(&tx, id)?;
        }
        let old=tx.query_row("SELECT group_id,version,active FROM ws_github_bindings WHERE ws=? AND account_id=?",
            params![ws,id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,bool>(2)?))).optional()?;
        if let Some((existing, _, true)) = &old {
            manager(&tx, actor, ws, "github", Some(existing))?;
            if !bind && existing != group {
                return Err(conflict());
            }
        }
        if old.as_ref().map_or(0, |v| v.1) != input.version || (!bind && !old.is_some_and(|v| v.2))
        {
            return Err(conflict());
        }
        tx.execute("INSERT INTO ws_github_bindings(ws,account_id,group_id,allow_write,allow_delete,active,granted_by)
            VALUES(?,?,?,?,?,?,?) ON CONFLICT(ws,account_id) DO UPDATE SET group_id=excluded.group_id,
            allow_write=excluded.allow_write,allow_delete=excluded.allow_delete,active=excluded.active,
            granted_by=excluded.granted_by,version=version+1,updated=unixepoch()",
            params![ws,id,group,bind&&input.allow_write,bind&&input.allow_delete,bind,actor.name])?;
    } else {
        let (source, live) = tx
            .query_row(
                "SELECT group_id,enabled AND (expires IS NULL OR expires>unixepoch())
             FROM ws_cloud_accounts WHERE ws='personal' AND id=?",
                [id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)),
            )
            .optional()?
            .ok_or_else(denied)?;
        require(&tx, actor, "personal", "cloud.manage", Some(&source))?;
        if !cloud_owner(&tx, id, &actor.name)? || (bind && !live) {
            return Err(denied());
        }
        let previous:Option<String>=tx.query_row(
            "SELECT target_group_id FROM ws_cloud_shares WHERE owner_ws='personal' AND account_id=? AND target_ws=?",
            params![id,ws],|r|r.get(0)).optional()?;
        if let Some(existing) = &previous {
            manager(&tx, actor, ws, "cloud", Some(existing))?;
        }
        if tx.execute(
            "UPDATE ws_cloud_accounts SET version=version+1,lease=NULL,lease_until=NULL
            WHERE ws='personal' AND id=? AND version=?",
            params![id, input.version],
        )? != 1
        {
            return Err(conflict());
        }
        if bind {
            super::cloud::check_share(&tx, actor, "personal", id, ws, group, input.allow_write)?;
            tx.execute("INSERT INTO ws_cloud_shares(owner_ws,account_id,target_ws,target_group_id,allow_write,granted_by)
                VALUES('personal',?,?,?,?,?) ON CONFLICT(owner_ws,account_id,target_ws) DO UPDATE SET
                target_group_id=excluded.target_group_id,allow_write=excluded.allow_write,
                granted_by=excluded.granted_by,created_at=unixepoch()",params![id,ws,group,input.allow_write,actor.name])?;
        } else if previous.as_deref() != Some(group) {
            return Err(conflict());
        } else {
            tx.execute("DELETE FROM ws_cloud_shares WHERE owner_ws='personal' AND account_id=? AND target_ws=?",params![id,ws])?;
        }
    }
    let action = format!("integration.{}.{}", input.kind, input.action);
    audit(&tx, actor, ws, &action, id, "success")?;
    audit(&tx, actor, "personal", &action, id, "success")?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;

    fn fixture(c: &Connection) -> AppResult<Actor> {
        c.execute_batch(r#"
            INSERT INTO users(username,role,password) VALUES ('creator','admin','unused'),('other','admin','unused');
            INSERT OR IGNORE INTO ws_members(ws,username,role) VALUES('personal','creator','owner');
            INSERT INTO sessions(token_hash,created_at,expires_at,last_seen_at)
              VALUES('session','2025-01-01T00:00:00Z','2099-01-01T00:00:00Z','2025-01-01T00:00:00Z');
            INSERT INTO identities(token,username,grant_epoch) VALUES('session','creator','active');
            INSERT INTO ws_spaces(id,name,kind,organization) VALUES ('team-a','A','team','Org'),('team-b','B','team','Org');
            INSERT INTO ws_groups(ws,id,name,project,environment)
              VALUES ('team-a','blue','Blue','project','dev'),('team-a','red','Red','project','prod'),
                     ('team-b','blue','Blue','project','dev');
            INSERT INTO ws_members(ws,username,role) VALUES('team-a','creator','owner');
            INSERT INTO ws_services(ws,id,name,permissions,group_ids)
              VALUES('team-a','svc','Service','["cloud.read","cloud.write","github.read","github.write"]','["blue","red"]');
            INSERT INTO ws_keys(id,ws,service_id,name,hint,digest,expires,permissions,group_ids,host_ids)
              VALUES('wk','team-a','svc','Bot','key','proof',unixepoch()+3600,
                '["cloud.read","cloud.write","github.read","github.write"]','["blue"]','[]');
            INSERT INTO access_key_profiles(key_kind,key_id,workspace_id,cloud_scope_mode)
              VALUES('workspace','wk','team-a','explicit');
            INSERT INTO project_keys(id,kind,label,ciphertext) VALUES('gh','github','Demo','sealed');
            INSERT INTO jobs(kind,target,actor,status) VALUES('github.account.create','gh','creator','success');
            INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,encrypted)
              VALUES ('personal','cf','default','Personal','cloudflare','','opaque');
            INSERT INTO iam_cloud_owners(ws,account_id,creator) VALUES ('personal','cf','creator');
        "#)?;
        Ok(Actor {
            name: "creator".into(),
            proof: None,
            session: Some(AuthSession {
                token_hash: "session".into(),
                identity: crate::security::identity::Identity {
                    username: "creator".into(),
                    role: "admin".into(),
                    grant: Some("active".into()),
                },
            }),
        })
    }

    fn change(kind: &str, version: i64, write: bool) -> Change {
        Change {
            action: "bind".into(),
            kind: kind.into(),
            account_id: if kind == "github" {
                "gh".into()
            } else {
                "cf".into()
            },
            group_id: "blue".into(),
            allow_write: write,
            allow_delete: false,
            version,
        }
    }

    #[tokio::test]
    async fn github_reference_requires_creator_binding_key_group_and_live_caps() -> AppResult<()> {
        Database::open_in_memory()?.with_conn(|c|{
            let actor=fixture(c)?;
            let permitted=|write,delete|require_key_github_binding(c,"workspace","wk","gh",write,delete);
            require_github_owner(c,"gh","creator")?;
            assert!(require_github_owner(c,"gh","other").is_err());
            c.execute("INSERT INTO jobs(kind,target,actor,status) VALUES('github.install','gh','other','success')",[])?;
            assert!(require_github_owner(c,"gh","other").is_err());
            assert!(permitted(false,false).is_err());
            let grant="INSERT INTO access_key_github_grants(key_kind,key_id,account_id,allow_write,sealed)
                VALUES('workspace','wk','gh',1,'unattended')";
            c.execute(grant,[])?;
            apply(c,&actor,"team-a",change("github",0,false))?;
            assert!(!c.prepare("SELECT 1 FROM access_key_github_grants")?.exists([])?);
            permitted(false,false)?;
            assert!(permitted(true,false).is_err());
            assert!(require_github_binding(c,"team-b","gh",false,false).is_err());
            assert!(apply(c,&actor,"team-a",change("github",0,true)).is_err());
            apply(c,&actor,"team-a",change("github",1,true))?;
            permitted(true,false)?;
            assert!(permitted(true,true).is_err());
            c.execute("UPDATE ws_keys SET group_ids='[\"red\"]' WHERE id='wk'",[])?;
            assert!(permitted(false,false).is_err());
            c.execute("UPDATE ws_keys SET group_ids='[\"blue\"]' WHERE id='wk'",[])?;
            c.execute("UPDATE ws_services SET permissions='[\"github.read\"]' WHERE id='svc'",[])?;
            assert!(permitted(true,false).is_err());
            c.execute(grant,[])?;
            let mut revoke=change("github",2,false);
            revoke.action="unbind".into();
            apply(c,&actor,"team-a",revoke)?;
            assert!(permitted(false,false).is_err());
            assert!(!c.prepare("SELECT 1 FROM access_key_github_grants")?.exists([])?);
            assert_eq!(c.query_row("SELECT count(*) FROM project_keys",[],|r|r.get::<_,i64>(0))?,1);
            Ok(())
        }).await
    }

    #[tokio::test]
    async fn cloud_reference_rechecks_source_workspace_group_and_downgrade() -> AppResult<()> {
        Database::open_in_memory()?.with_conn(|c|{
            let actor=fixture(c)?;
            assert!(!cloud_owner(c,"cf","other")?);
            let mut ctx=CloudKeyContext::legacy("proof",true,true,true);
            ctx.key_id="wk".into();
            ctx.admission=(1,0);
            ctx.workspace_id="team-a".into();
            ctx.has_profile=true;
            ctx.cloud_scope_mode="explicit".into();
            let read=json!({"account_id":"cf","path":"/zones","method":"GET"});
            let write=json!({"account_id":"cf","path":"/zones","method":"POST","body":{"name":"example.org"}});
            assert!(prepare_cloud_call_v2(c,&ctx,&read).is_err());
            apply(c,&actor,"team-a",change("cloud",1,true))?;
            // The old group-wide machine reader must not inherit a private reference.
            let inherited=CloudKeyContext::legacy("proof",true,true,true);
            assert!(prepare_cloud_call_v2(c,&inherited,&read).is_err());
            assert!(prepare_cloud_call_v2(c,&ctx,&read).is_err());
            c.execute("INSERT INTO access_key_cloud_grants(key_kind,key_id,owner_ws,account_id,allow_write)
                VALUES('workspace','wk','personal','cf',1)",[])?;
            let first=prepare_cloud_call_v2(c,&ctx,&write)?;
            assert_eq!(first.workspace_id,"team-a");
            assert!(first.is_write);
            assert!(!first.delegated);
            let mut spoof=read.clone();
            spoof["workspace_id"]=json!("personal");
            assert!(prepare_cloud_call_v2(c,&ctx,&spoof).is_err());
            apply(c,&actor,"team-a",change("cloud",2,false))?;
            assert!(prepare_cloud_call_v2(c,&ctx,&write).is_err());
            prepare_cloud_call_v2(c,&ctx,&read)?;
            let mut moved=change("cloud",3,false);
            moved.group_id="red".into();
            apply(c,&actor,"team-a",moved)?;
            assert!(prepare_cloud_call_v2(c,&ctx,&read).is_err());
            assert!(!c.prepare("SELECT 1 FROM access_key_cloud_grants")?.exists([])?);
            assert_eq!(c.query_row("SELECT count(*) FROM ws_cloud_accounts",[],|r|r.get::<_,i64>(0))?,1);
            Ok(())
        }).await
    }
    #[tokio::test]
    async fn private_source_owner_loss_disables_references_without_erasing_ciphertext()
    -> AppResult<()> {
        Database::open_in_memory()?
            .with_conn(|c| {
                let actor = fixture(c)?;
                c.execute(
                    "INSERT INTO github_account_meta(account_id) VALUES('gh')",
                    [],
                )?;
                apply(c, &actor, "team-a", change("github", 0, true))?;
                apply(c, &actor, "team-a", change("cloud", 1, true))?;
                c.execute("UPDATE users SET disabled=1 WHERE username='creator'", [])?;
                assert!(require_active_account(c, "gh").is_err());
                assert!(
                    !c.prepare("SELECT 1 FROM ws_github_bindings WHERE active=1")?
                        .exists([])?
                );
                assert!(!c.prepare("SELECT 1 FROM ws_cloud_shares")?.exists([])?);
                assert!(
                    c.prepare(
                        "SELECT 1 FROM ws_cloud_accounts WHERE enabled=0 AND encrypted='opaque'"
                    )?
                    .exists([])?
                );
                assert!(
                    c.prepare("SELECT 1 FROM project_keys WHERE ciphertext='sealed'")?
                        .exists([])?
                );
                c.execute("DELETE FROM users WHERE username='creator'", [])?;
                c.execute(
                    "INSERT INTO users(username,role,password) VALUES('creator','admin','unused')",
                    [],
                )?;
                assert!(require_github_owner(c, "gh", "creator").is_err());
                assert!(!cloud_owner(c, "cf", "creator")?);
                Ok(())
            })
            .await
    }
}
