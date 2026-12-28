//! Immutable tool names form an upper bound, intersected with current scopes,
//! per-host roles, workspace membership and provider grants on every use.
use super::*;
use crate::api::workspaces::iam_check;

pub(super) fn snapshot(c: &Connection, kind: &str, id: &str) -> AppResult<Vec<String>> {
    let raw: String = c
        .prepare_cached("SELECT tools FROM iam_key_tools WHERE key_kind=? AND key_id=?")?
        .query_row(params![kind, id], |r| r.get(0))
        .optional()?
        .ok_or_else(unauthorized)?;
    serde_json::from_str(&raw).map_err(|_| unauthorized())
}

// An edit may explicitly add a new scope or previously excluded tool. A
// rename, credential rotation or re-save of the same wildcard must not adopt
// tools registered since the original authorization.
pub(super) fn capture(
    c: &Connection,
    id: &str,
    preview: &Key,
    previous: Option<Key>,
) -> AppResult<Vec<&'static str>> {
    let mut tools = catalog::effective_tools(preview);
    if let Some(mut prior) = previous {
        let saved = prior.tool_snapshot.take().ok_or_else(unauthorized)?;
        tools.retain(|name| {
            saved.iter().any(|it| it.as_str() == *name)
                || !catalog::allowed(&prior, name)
                || preview.access.tools.iter().any(|it| it.as_str() == *name)
        });
    }
    if c.execute(
        "UPDATE iam_key_tools SET tools=? WHERE key_kind='client' AND key_id=?",
        params![json!(tools).to_string(), id],
    )? != 1
    {
        return Err(unauthorized());
    }
    Ok(tools)
}

pub(super) fn host(
    c: &Connection,
    owner: &str,
    ws: &str,
    id: &str,
    execute: bool,
) -> AppResult<()> {
    access_center::verify_runtime_host_workspace(c, ws, id)?;
    iam_check(c, ws, owner, "inventory.read", Some(id))?;
    if execute {
        iam_check(c, ws, owner, "plan.create", Some(id))?;
    }
    Ok(())
}

pub(super) fn check_client(c: &Connection, k: &mut Key) -> AppResult<()> {
    let ws = &k.profile.workspace_id;
    if k.profile.has_profile {
        access_center::verify_admin_workspace_manage(c, &k.owner, ws)?;
    }
    for scope in &k.scopes {
        if is_cloud_scope(scope) || is_github_scope(scope) {
            iam_check(c, ws, &k.owner, scope, None)?;
        }
    }
    // Exclude dynamic matches from other workspaces, including aggregate
    // tools (hosts_list, fleet_status and job logs) without a host argument.
    if ws != "personal" {
        let tools = catalog::effective_tools(k);
        for id in &k.hosts {
            let execute = tools.iter().any(|tool| {
                catalog::requires_execution(tool) && k.profile.permits_tool_on_host(tool, id)
            });
            host(c, &k.owner, ws, id, execute)?;
        }
        k.visible_hosts
            .retain(|id| k.hosts.contains(id) || host(c, &k.owner, ws, id, false).is_ok());
    }
    Ok(())
}

/// Bind the identity that received the secret, not the service author or
/// an administrator who later edited its label. Caller owns the issuance tx.
pub(in crate::api) fn bind_workspace_issuer(
    c: &Connection,
    ws: &str,
    id: &str,
    actor: &str,
) -> AppResult<()> {
    iam_check(c, ws, actor, "keys.manage", None)?;
    let principal:String=c.query_row(
        "SELECT p.id FROM iam_users p JOIN users u USING(username) WHERE p.username=? AND u.disabled=0",
        [actor], |r|r.get(0)).optional()?.ok_or_else(denied)?;
    if c.execute("UPDATE iam_key_tools SET
        previous_issuer_id=CASE WHEN (SELECT previous FROM ws_keys WHERE id=?1 AND ws=?2) IS NOT NULL THEN issuer_id END,
        issuer_id=?3 WHERE key_kind='workspace' AND key_id=?1 AND EXISTS(
            SELECT 1 FROM ws_keys WHERE id=?1 AND ws=?2 AND revoked IS NULL AND disabled=0 AND expires>unixepoch())",
        params![id,ws,principal])? != 1 {
        return Err(denied());
    }
    // A temporary member cannot hand out a permanent service credential.
    c.execute(
        "UPDATE ws_keys SET expires=min(expires,coalesce((
        SELECT m.expires_at FROM iam_members m JOIN iam_spaces s ON m.org=s.org
        WHERE m.user_id=?1 AND s.ws=?2),expires)) WHERE id=?3 AND ws=?2",
        params![principal, ws, id],
    )?;
    let proof: String = c.query_row("SELECT digest FROM ws_keys WHERE id=?", [id], |r| r.get(0))?;
    verify_workspace_issuer(c, id, &proof)
}

/// Check the actual bearer (including the old secret during handover).
/// Never derive authority from the issuer. Service permissions are checked
/// separately by workspaces::access against the current service policy.
pub(in crate::api) fn verify_workspace_issuer(
    c: &Connection,
    id: &str,
    proof: &str,
) -> AppResult<()> {
    let (ws, issuer, permissions, ceiling): (String, Option<String>, String, String) = c
        .prepare_cached(
            "SELECT k.ws,CASE WHEN k.digest=?2 THEN t.issuer_id ELSE t.previous_issuer_id END,
               k.permissions,s.permissions
        FROM ws_keys k JOIN iam_key_tools t ON t.key_kind='workspace' AND k.id=t.key_id
        JOIN ws_services s ON s.ws=k.ws AND s.id=k.service_id AND s.disabled=0
        WHERE k.id=?1 AND k.revoked IS NULL AND k.disabled=0 AND k.expires>unixepoch()
        AND (k.digest=?2 OR (k.previous=?2 AND k.overlap_until>unixepoch()))",
        )?
        .query_row(params![id, proof], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()?
        .ok_or_else(denied)?;
    let Some(issuer) = issuer else {
        // No reliable historical issuance event. Existing legacy services
        // keep their old boundary until adoption, which requires rotation.
        if crate::api::workspaces::iam::managed(c, &ws)? {
            return Err(denied());
        }
        return Ok(());
    };
    let name:String=c.prepare_cached(
        "SELECT p.username FROM iam_users p JOIN users u USING(username) WHERE p.id=? AND u.disabled=0")?
        .query_row([issuer],|r|r.get(0)).optional()?.ok_or_else(denied)?;
    if crate::api::workspaces::iam::managed(c, &ws)? {
        let mut effective: Vec<String> =
            serde_json::from_str(&permissions).map_err(|_| denied())?;
        let cap: Vec<String> = serde_json::from_str(&ceiling).map_err(|_| denied())?;
        effective.retain(|p| cap.contains(p));
        crate::api::workspaces::iam::check_issuer(c, &ws, &name, &effective)?;
    }
    Ok(())
}

pub(super) fn workspace_key(c: &Connection, proof: &str) -> AppResult<Key> {
    let (id, read, write, gh_read, gh_write) =
        crate::api::workspaces::client_workspace_tool_scopes(c, proof)?;
    let (ws,version):(String,i64)=c.query_row(
        "SELECT ws,version FROM ws_keys WHERE id=? AND disabled=0 AND revoked IS NULL AND expires>unixepoch()",
        [&id],|r| Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or_else(unauthorized)?;
    let mut profile = access_center::load_profile(c, "workspace", &id)?;
    if profile.has_profile && profile.workspace_id != ws {
        return Err(unauthorized());
    }
    profile.workspace_id = ws;
    let scopes = [
        (read, "cloud.read"),
        (write, "cloud.write"),
        (gh_read, "github.read"),
        (gh_write, "github.write"),
    ]
    .into_iter()
    .filter(|(ok, _)| *ok)
    .map(|(_, s)| s.to_owned())
    .collect();
    Ok(Key {
        id: format!("workspace:{id}"),
        workspace_proof: Some(proof.into()),
        generation: version,
        profile,
        scopes,
        tool_snapshot: Some(snapshot(c, "workspace", &id)?),
        ..Key::default()
    })
}

pub(super) fn workspace_boundary(c: &Connection, k: &Key, tool: &str) -> AppResult<()> {
    let fresh = workspace_key(c, k.workspace_proof.as_deref().ok_or_else(unauthorized)?)?;
    if k.id != fresh.id
        || k.generation != fresh.generation
        || k.scopes != fresh.scopes
        || !catalog::allowed(&fresh, tool)
    {
        return Err(unauthorized());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frozen_tool_set_survives_wildcard_resave_and_fails_closed() -> AppResult<()> {
        Database::open_in_memory()?.with_conn(|c| {
            c.execute_batch(r#"
              INSERT INTO users(username,role,password) VALUES('owner','admin','');
              INSERT INTO client_keys(id,owner,name,digest,hint,scopes,expires)
                VALUES('key','owner','fixture','digest','hint','["monitor","shell"]',unixepoch()+600);
              UPDATE iam_key_tools SET tools='["host_metrics"]' WHERE key_id='key';
            "#)?;
            let old=active(c,"key")?;
            assert_eq!(catalog::effective_tools(&old), ["host_metrics"]);
            let mut preview=old.clone();
            preview.tool_snapshot=None;
            assert!(catalog::allowed(&preview,"server_exec"));
            assert_eq!(capture(c,"key",&preview,Some(old.clone()))?,["host_metrics"]);
            assert!(client_boundary(c,"key",(old.generation,old.serial),"server_exec").is_err());
            preview.access.tools=vec!["host_metrics".into(),"server_exec".into()];
            capture(c,"key",&preview,Some(old))?;
            assert!(catalog::allowed(&active(c,"key")?,"server_exec"));
            c.execute("UPDATE iam_key_tools SET tools='[]' WHERE key_id='key'",[])?;
            assert!(catalog::effective_tools(&active(c,"key")?).is_empty());
            c.execute("DELETE FROM iam_key_tools WHERE key_id='key'",[])?;
            assert!(active(c,"key").is_err());
            // Removal of an explicit profile must not restore inherited permissions.
            c.execute("INSERT INTO access_key_profiles(key_kind,key_id) VALUES('client','key')",[])?;
            c.execute("DELETE FROM access_key_profiles WHERE key_id='key'",[])?;
            assert!(c.prepare("SELECT 1 FROM client_keys WHERE id='key' AND revoked IS NOT NULL")?.exists([])?);
            Ok(())
        }).await
    }

    #[tokio::test]
    async fn workspace_resume_does_not_reactivate_old_admission() -> AppResult<()> {
        Database::open_in_memory()?.with_conn(|c| {
            c.execute_batch(r#"
              INSERT INTO ws_services(ws,id,name,permissions,group_ids) VALUES('personal','svc','Fixture','["cloud.read"]','["default"]');
              INSERT INTO ws_keys(id,ws,service_id,name,hint,digest,expires,permissions,group_ids,host_ids)
                VALUES('key','personal','svc','fixture','hint','proof',unixepoch()+600,'["cloud.read"]','["default"]','[]');
            "#)?;
            let key=workspace_key(c,"proof")?;
            workspace_boundary(c,&key,"cloud_accounts_list")?;
            c.execute("UPDATE ws_keys SET disabled=1,version=version+1 WHERE id='key'",[])?;
            assert!(workspace_key(c,"proof").is_err());
            c.execute("UPDATE ws_keys SET disabled=0,version=version+1 WHERE id='key'",[])?;
            assert!(workspace_boundary(c,&key,"cloud_accounts_list").is_err());
            let live=workspace_key(c,"proof")?;
            workspace_boundary(c,&live,"cloud_accounts_list")?;
            c.execute("UPDATE iam_key_tools SET tools='[]' WHERE key_kind='workspace' AND key_id='key'",[])?;
            assert!(workspace_boundary(c,&live,"cloud_accounts_list").is_err());
            Ok(())
        }).await
    }

    #[tokio::test]
    async fn grant_change_cancels_only_the_affected_oauth_admissions() -> AppResult<()> {
        Database::open_in_memory()?.with_conn(|c| {
            c.execute_batch(r#"
              INSERT INTO users(username,role,password) VALUES('owner','admin','');
              INSERT INTO client_keys(id,owner,name,digest,hint,scopes,expires)
                VALUES('key','owner','fixture','digest','hint','["monitor","shell"]',unixepoch()+600);
              INSERT INTO client_access(key_id,serial) VALUES('key',1);
              INSERT INTO oauth_clients(client_id,client_name) VALUES('demo','Example');
              INSERT INTO oauth_tokens(id,client_id,key_id,owner,scope,resource,access_token_hash,access_expires_at,refresh_expires_at)
                VALUES('session','demo','key','owner','mcp:tools shell','https://example.test/mcp','hash',unixepoch()+300,unixepoch()+600);
              INSERT INTO client_requests(id,key_id,request_id,host_id,tool,digest,stamp,payload,status,mode)
                VALUES('oauth','key','oauth','h','server_exec','digest','stamp','cipher','pending','approval'),
                      ('personal','key','personal','h','server_exec','digest','stamp','cipher','pending','approval');
              INSERT INTO client_admissions SELECT 'oauth',-serial,1 FROM oauth_token_serials WHERE token_id='session';
              INSERT INTO client_admissions VALUES('personal',1,1);
              UPDATE client_access SET tools='["host_metrics"]' WHERE key_id='key';
            "#)?;
            assert!(c.prepare("SELECT 1 FROM oauth_tokens WHERE id='session' AND revoked_at IS NOT NULL")?.exists([])?);
            assert!(c.prepare("SELECT 1 FROM client_requests WHERE id='oauth' AND phase='cancelled' AND payload=''")?.exists([])?);
            assert!(c.prepare("SELECT 1 FROM client_requests WHERE id='personal' AND status='pending'")?.exists([])?);
            c.execute("UPDATE client_access SET disabled=1 WHERE key_id='key'",[])?;
            assert!(c.prepare("SELECT 1 FROM client_requests WHERE id='personal' AND phase='cancelled' AND payload=''")?.exists([])?);
            Ok(())
        }).await
    }

    #[tokio::test]
    async fn stable_issuers_and_handover_do_not_follow_reused_login() -> AppResult<()> {
        Database::open_in_memory()?.with_conn(|c| {
            c.execute_batch(r#"
              INSERT INTO users(username,role,password) VALUES ('alice','admin',''),('bob','admin','');
              INSERT INTO ws_services(ws,id,name,permissions,group_ids) VALUES('personal','svc','Svc','["cloud.read"]','["default"]');
              INSERT INTO ws_keys(id,ws,service_id,name,hint,digest,expires,permissions,group_ids,host_ids)
                VALUES('key','personal','svc','fixture','hint','first',unixepoch()+600,'["cloud.read"]','["default"]','[]');
            "#)?;
            bind_workspace_issuer(c,"personal","key","alice")?;
            c.execute_batch("UPDATE users SET username='renamed' WHERE username='alice';
                INSERT INTO users(username,role,password) VALUES('alice','admin','');")?;
            crate::api::workspaces::revoke_held(c,None,"alice","bob")?;
            verify_workspace_issuer(c,"key","first")?;
            c.execute("UPDATE ws_keys SET previous=digest,digest='second',overlap_until=unixepoch()+120 WHERE id='key'",[])?;
            bind_workspace_issuer(c,"personal","key","bob")?;
            verify_workspace_issuer(c,"key","first")?;
            verify_workspace_issuer(c,"key","second")?;
            crate::api::workspaces::revoke_held(c,Some("personal"),"renamed","bob")?;
            assert!(verify_workspace_issuer(c,"key","first").is_err());
            verify_workspace_issuer(c,"key","second")?;
            c.execute_batch("UPDATE users SET disabled=1 WHERE username='bob';
                UPDATE users SET disabled=0 WHERE username='bob';")?;
            assert!(verify_workspace_issuer(c,"key","second").is_err());
            Ok(())
        }).await
    }

    #[tokio::test]
    async fn managed_service_cannot_outlive_temporary_issuer() -> AppResult<()> {
        Database::open_in_memory()?.with_conn(|c| {
            c.execute_batch(r#"
              INSERT INTO users(username,role,password) VALUES ('alice','viewer','');
              INSERT INTO iam_orgs(id,name) VALUES ('org','Org');
              INSERT INTO ws_spaces(id,name,kind,organization) VALUES ('team','Team','team','Org');
              UPDATE iam_spaces SET org='org' WHERE ws='team';
              INSERT INTO iam_members(org,user_id,role,expires_at)
                SELECT 'org',id,'admin',unixepoch()+120 FROM iam_users WHERE username='alice';
              INSERT INTO ws_members(ws,username,role) VALUES ('team','alice','admin');
              INSERT INTO ws_groups VALUES('team','red','Red','Project','staging');
              INSERT INTO ws_services(ws,id,name,permissions,group_ids) VALUES('team','svc','Svc','["cloud.read"]','["red"]');
              INSERT INTO ws_keys(id,ws,service_id,name,hint,digest,expires,permissions,group_ids,host_ids)
                VALUES('key','team','svc','fixture','hint','proof',unixepoch()+900,'["cloud.read"]','["red"]','[]');
            "#)?;
            assert!(workspace_key(c,"proof").is_err());
            bind_workspace_issuer(c,"team","key","alice")?;
            assert!(c.prepare("SELECT 1 FROM ws_keys WHERE id='key' AND expires<=unixepoch()+120")?.exists([])?);
            let live=workspace_key(c,"proof")?;
            c.execute("UPDATE iam_members SET expires_at=unixepoch()-1 WHERE org='org'",[])?;
            assert!(workspace_boundary(c,&live,"cloud_accounts_list").is_err());
            assert!(workspace_key(c,"proof").is_err());
            Ok(())
        }).await
    }

    #[tokio::test]
    async fn restored_membership_needs_new_consent_only_in_the_affected_workspace() -> AppResult<()>
    {
        Database::open_in_memory()?
            .with_conn(|c| {
                c.execute_batch(
                    r#"
              INSERT INTO users(username,role,password) VALUES('alice','admin','');
              INSERT INTO ws_spaces(id,name,kind,organization) VALUES('team','Team','team','Org');
              INSERT INTO ws_members(ws,username,role) VALUES('team','alice','admin');
              INSERT INTO client_keys(id,owner,name,digest,hint,scopes,expires)
                VALUES('team-key','alice','Team','a','hint','["monitor"]',unixepoch()+600),
                      ('other-key','alice','Personal','b','hint','["monitor"]',unixepoch()+600);
              INSERT INTO access_key_profiles(key_kind,key_id,workspace_id)
                VALUES('client','team-key','team'),('client','other-key','personal');
            "#,
                )?;
                active(c, "team-key")?;
                c.execute_batch(
                    "UPDATE ws_members SET disabled=1 WHERE ws='team' AND username='alice';
                UPDATE ws_members SET disabled=0 WHERE ws='team' AND username='alice';",
                )?;
                assert!(active(c, "team-key").is_err());
                active(c, "other-key")?;
                Ok(())
            })
            .await
    }
}
