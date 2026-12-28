use super::*;
use providers::Inventory;

const COLUMNS:&str="SELECT a.ws,a.id,a.group_id,a.name,a.provider,a.region,a.extra,a.enabled,a.version,a.expires,a.last_sync,a.next_sync,
 CASE WHEN NOT a.enabled THEN 'disabled' WHEN a.expires<=unixepoch() THEN 'expired'
 WHEN a.lease_until>unixepoch() THEN 'syncing' WHEN a.lease IS NOT NULL THEN 'interrupted' ELSE a.status END,
 a.delegated IS NOT NULL,
 (SELECT count(*) FROM ws_cloud_items i JOIN ws_resources r ON i.ws=r.ws AND i.resource=r.id WHERE i.ws=a.ws AND i.account=a.id AND r.state!='missing'), a.summary,a.service_id,a.interval_secs,a.scheduled_at,a.account_id
 FROM ws_cloud_accounts a";
fn sync_error_detail(status: &str, summary: &Value) -> Option<String> {
    if status != "failed" && summary["_sync"]["success"].as_bool() != Some(false) {
        return None;
    }
    if let Some(detail) = summary["_sync"]["error_detail"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
    {
        return Some(detail.to_owned());
    }
    match summary["_sync"]["error"].as_str() {
        Some("UPSTREAM_ERROR") => Some("云端 API 请求失败，请检查凭据、Account ID 与权限".into()),
        Some("VAULT_LOCKED") => Some("凭据库已锁定".into()),
        Some("WORKSPACE_SCOPE") => Some("云账户权限不足".into()),
        Some("CONFLICT") => Some("同步期间账户配置发生变更".into()),
        Some(_) if status == "failed" => Some("云资源同步失败".into()),
        _ => None,
    }
}
fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Account> {
    let parse = |i| {
        rusqlite::Error::InvalidColumnType(
            i,
            "invalid account JSON".into(),
            rusqlite::types::Type::Text,
        )
    };
    let status: String = r.get(12)?;
    let summary: Value = serde_json::from_str(&r.get::<_, String>(15)?).map_err(|_| parse(15))?;
    let last_error = sync_error_detail(&status, &summary);
    Ok(Account {
        ws: r.get(0)?,
        id: r.get(1)?,
        group_id: r.get(2)?,
        name: r.get(3)?,
        provider: r.get(4)?,
        region: r.get(5)?,
        account_id: r.get(19)?,
        extra: serde_json::from_str(&r.get::<_, String>(6)?).map_err(|_| parse(6))?,
        enabled: r.get(7)?,
        version: r.get(8)?,
        expires: r.get(9)?,
        last_sync: r.get(10)?,
        next_sync: r.get(11)?,
        status,
        last_error,
        delegated: r.get(13)?,
        count: r.get(14)?,
        service_id: r.get(16)?,
        interval_secs: r.get(17)?,
        scheduled_at: r.get(18)?,
        summary,
        shared: false,
        source_ws: None,
        shared_allow_write: None,
        shares: Vec::new(),
    })
}
fn load_shares(c: &Connection, owner_ws: &str, account_id: &str) -> AppResult<Vec<CloudShare>> {
    let mut stmt = c.prepare_cached(
        "SELECT target_ws, target_group_id, allow_write, granted_by, created_at \
         FROM ws_cloud_shares WHERE owner_ws=? AND account_id=? ORDER BY target_ws",
    )?;
    let rows = stmt
        .query_map(params![owner_ws, account_id], |r| {
            Ok(CloudShare {
                target_ws: r.get(0)?,
                target_group_id: r.get(1)?,
                allow_write: r.get(2)?,
                granted_by: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}
pub(super) fn load(c: &Connection, ws: &str, id: &str) -> AppResult<Account> {
    let mut acc = c
        .query_row(
            &format!("{COLUMNS} WHERE a.ws=? AND a.id=?"),
            params![ws, id],
            row,
        )
        .optional()?
        .ok_or_else(denied)?;
    acc.shares = load_shares(c, &acc.ws, &acc.id)?;
    Ok(acc)
}
pub(super) fn private_source(c: &Connection, source: &str, id: &str) -> AppResult<bool> {
    Ok(source == "personal" && c.prepare_cached(
        "SELECT 1 FROM iam_cloud_owners WHERE ws='personal' AND account_id=?"
    )?.exists([id])?)
}

// Historical group-scoped machines retain access to their original inventory.
// They must not automatically acquire a newly private credential or reference.
fn visible(c: &Connection, actor: &Actor, ws: &str, source: &str, id: &str) -> AppResult<bool> {
    if !private_source(c, source, id)? { return Ok(true); }
    if actor.proof.is_none() {
        return Ok(ws != source || super::super::integrations::cloud_owner(c, id, &actor.name)?);
    }
    let key = actor.name.strip_prefix("machine:").ok_or_else(denied)?;
    Ok(c.prepare_cached(
        "SELECT 1 FROM access_key_cloud_grants g JOIN access_key_profiles p USING(key_kind,key_id)
         WHERE g.key_kind='workspace' AND g.key_id=? AND p.workspace_id=?
         AND p.cloud_scope_mode='explicit' AND g.owner_ws=? AND g.account_id=? AND g.allow_read=1"
    )?.exists(params![key,ws,source,id])?)
}

pub(super) fn authorized(c: &Connection, actor: &Actor, ws: &str) -> AppResult<Vec<Account>> {
    require(c, actor, ws, "cloud.read", None)?;
    let access = super::super::access(c, actor, ws)?;
    let mut accounts = Vec::new();
    let mut stmt = c.prepare(&format!("{COLUMNS} WHERE a.ws=? ORDER BY a.name,a.id"))?;
    for item in stmt.query_map([ws], row)? {
        let mut account = item?;
        if !visible(c,actor,ws,ws,&account.id)? {
            continue;
        }
        if access.group(&account.group_id) {
            account.shares = load_shares(c, &account.ws, &account.id)?;
            accounts.push(account);
        }
    }
    // Include explicitly shared cloud account references (zero credential duplication).
    let mut shared_stmt = c.prepare(
        "SELECT s.owner_ws, s.account_id, s.target_group_id, s.allow_write \
         FROM ws_cloud_shares s WHERE s.target_ws=? ORDER BY s.owner_ws, s.account_id",
    )?;
    let share_rows = shared_stmt
        .query_map([ws], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, bool>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (owner_ws, aid, target_group, allow_write) in share_rows {
        if !access.group(&target_group) || !super::share_visible(c,&owner_ws,&aid,ws)?
            || !visible(c,actor,ws,&owner_ws,&aid)? {
            continue;
        }
        if let Some(mut acc) = c
            .query_row(
                &format!("{COLUMNS} WHERE a.ws=? AND a.id=?"),
                params![owner_ws, aid],
                row,
            )
            .optional()?
        {
            acc.shared = true;
            acc.source_ws = Some(owner_ws);
            acc.shared_allow_write = Some(allow_write);
            acc.group_id = target_group;
            // The source inventory worker is not delegated to this tenant.
            acc.service_id=None;
            acc.delegated=false;
            acc.interval_secs=0;
            acc.scheduled_at=None;
            accounts.push(acc);
        }
    }
    Ok(accounts)
}
pub(super) fn list(c: &Connection, actor: &Actor, ws: &str) -> AppResult<Value> {
    let mut accounts = authorized(c, actor, ws)?;
    for account in &mut accounts {
        if let Some(summary) = account.summary.as_object_mut() { summary.remove("_sync"); }
    }
    Ok(json!({"accounts":accounts,"providers":providers()}))
}
pub(super) fn detail(
    c: &Connection,
    actor: &Actor,
    ws: &str,
    id: &str,
    cursor: Option<String>,
) -> AppResult<Value> {
    require(c, actor, ws, "cloud.read", None)?;
    let mut a = load(c, ws, id)?;
    if !visible(c,actor,ws,ws,id)? {
        return Err(denied());
    }
    if let Some(summary) = a.summary.as_object_mut() { summary.remove("_sync"); }
    require(c, actor, ws, "cloud.read", Some(&a.group_id))?;
    let mut after = "";
    if let Some(token) = &cursor {
        let (v, rid) = token.split_once(':').ok_or_else(bad)?;
        if v!=a.version.to_string()||!c.query_row("SELECT EXISTS(SELECT 1 FROM ws_cloud_items WHERE ws=? AND account=? AND resource=?)",params![ws,id,rid],|r|r.get::<_,bool>(0))?{return Err(conflict())}
        after = rid;
    }
    let mut stmt=c.prepare("SELECT r.id,r.kind,r.name,r.external_id,r.state,i.details FROM ws_cloud_items i JOIN ws_resources r ON r.ws=i.ws AND r.id=i.resource
        WHERE i.ws=? AND i.account=? AND r.group_id=? AND i.resource>? ORDER BY i.resource LIMIT 101")?;
    let mut rows = stmt.query(params![ws, id, a.group_id, after])?;
    let mut items = Vec::new();
    let mut last = String::new();
    let mut next = None;
    while let Some(r) = rows.next()? {
        if items.len() == 100 {
            next = Some(format!("{}:{last}", a.version));
            break;
        }
        last = r.get(0)?;
        let details: Value = serde_json::from_str(&r.get::<_, String>(5)?)?;
        items.push(
            json!({"id":last,"kind":r.get::<_,String>(1)?,"name":r.get::<_,String>(2)?,
            "external_id":r.get::<_,String>(3)?,"state":r.get::<_,String>(4)?,"details":details}),
        );
    }
    Ok(json!({"account":a,"items":items,"next_cursor":next}))
}
pub(super) fn manage(c: &Connection, actor: &Actor, a: &Account) -> AppResult<()> {
    require(c, actor, &a.ws, "cloud.manage", Some(&a.group_id))?;
    if a.ws=="personal" && !super::super::integrations::cloud_owner(c,&a.id,&actor.name)? {
        return Err(denied());
    }
    if actor.session.is_none()
        || !matches!(
            super::super::access(c, actor, &a.ws)?.role.as_str(),
            "owner" | "admin"
        )
    {
        return Err(denied());
    }
    Ok(())
}
pub(super) fn create(
    c: &Connection,
    actor: &Actor,
    a: &Account,
    encrypted: String,
) -> AppResult<Value> {
    let tx = c.unchecked_transaction()?;
    manage(&tx, actor, a)?;
    if !tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM ws_groups WHERE ws=? AND id=?)",
        params![a.ws, a.group_id],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(denied());
    }
    if tx.query_row(
        "SELECT count(*) FROM ws_cloud_accounts WHERE ws=?",
        [&a.ws],
        |r| r.get::<_, i64>(0),
    )? >= 128
    {
        return Err(busy());
    }
    if tx.execute("INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,account_id,extra,expires,encrypted) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
        params![a.ws,a.id,a.group_id,a.name,a.provider,a.region,a.account_id,json!(a.extra).to_string(),a.expires,encrypted])?!=1{return Err(conflict())}
    if a.ws=="personal" {
        tx.execute("INSERT INTO iam_cloud_owners(ws,account_id,creator) VALUES('personal',?,?)",
            params![a.id,actor.name])?;
    }
    audit(&tx, actor, &a.ws, "cloud.create", &a.id, "success")?;
    tx.commit()?;
    Ok(json!({"account":a}))
}
pub(super) fn modify(
    c: &Connection,
    actor: &Actor,
    a: &Account,
    change: Change,
    sealed: Option<String>,
) -> AppResult<Value> {
    let tx = c.unchecked_transaction()?;
    manage(&tx, actor, a)?;
    if tx.execute("UPDATE ws_cloud_accounts SET version=version+1,lease=NULL,lease_until=NULL WHERE ws=? AND id=? AND version=?",params![a.ws,a.id,a.version])?!=1{return Err(conflict())}
    let key = params![a.ws, a.id];
    let result = match change.action.as_str() {
        "remove" => {
            tx.execute("DELETE FROM ws_resources WHERE ws=?1 AND id IN (SELECT resource FROM ws_cloud_items WHERE ws=?1 AND account=?2)",key)?;
            tx.execute("DELETE FROM ws_cloud_accounts WHERE ws=? AND id=?", key)?;
            json!({"removed":true})
        }
        action => {
            match action {
                "rename" => {
                    if tx.execute(
                        "UPDATE OR IGNORE ws_cloud_accounts SET name=? WHERE ws=? AND id=?",
                        params![change.name, a.ws, a.id],
                    )? != 1
                    {
                        return Err(conflict());
                    }
                }
                "rotate" => {
                    let next_aid = change.account_id.as_deref().unwrap_or(&a.account_id);
                    tx.execute("UPDATE ws_cloud_accounts SET encrypted=?,expires=?,account_id=?,delegated=NULL,service_id=NULL,scheduled_at=NULL,interval_secs=0,status='unverified',summary='{}' WHERE ws=? AND id=?",params![sealed,change.expires,next_aid,a.ws,a.id])?;
                }
                "disable" => {
                    tx.execute(
                        "UPDATE ws_cloud_accounts SET enabled=0,delegated=NULL,service_id=NULL,scheduled_at=NULL,interval_secs=0 WHERE ws=? AND id=?",
                        key,
                    )?;
                }
                "enable" => {
                    tx.execute(
                        "UPDATE ws_cloud_accounts SET enabled=1 WHERE ws=? AND id=?",
                        key,
                    )?;
                }
                "grant" | "revoke" => {
                    if action == "grant" {
                        a.live()?
                    }
                    if let Some(s) = change.service_id.as_deref() {
                        service(&tx, a, s)?
                    }
                    tx.execute(
                        "UPDATE ws_cloud_accounts SET delegated=?1,service_id=?2,interval_secs=coalesce(?3,0),scheduled_at=unixepoch()+?3 WHERE ws=?4 AND id=?5",
                        params![sealed,change.service_id,change.interval_secs,a.ws,a.id],
                    )?;
                }
                "share" => {
                    let target_ws = change.target_ws.as_deref().ok_or_else(bad)?;
                    let target_group = change.target_group_id.as_deref().ok_or_else(bad)?;
                    let allow_write = change.allow_write.unwrap_or(false);
                    super::check_share(&tx,actor,&a.ws,&a.id,target_ws,target_group,allow_write)?;
                    tx.execute(
                        "INSERT INTO ws_cloud_shares(owner_ws,account_id,target_ws,target_group_id,allow_write,granted_by) \
                         VALUES(?1,?2,?3,?4,?5,?6) \
                         ON CONFLICT(owner_ws,account_id,target_ws) DO UPDATE SET \
                         target_group_id=excluded.target_group_id, allow_write=excluded.allow_write, granted_by=excluded.granted_by, created_at=unixepoch()",
                        params![a.ws, a.id, target_ws, target_group, allow_write, actor.name],
                    )?;
                }
                "unshare" => {
                    let target_ws = change.target_ws.as_deref().ok_or_else(bad)?;
                    tx.execute(
                        "DELETE FROM ws_cloud_shares WHERE owner_ws=? AND account_id=? AND target_ws=?",
                        params![a.ws, a.id, target_ws],
                    )?;
                }
                _ => return Err(bad()),
            }
            if action == "rotate" {
                let mut stmt = tx.prepare(
                    "SELECT g.key_kind, g.key_id, p.workspace_id, \
                            CASE WHEN g.key_kind='client' THEN coalesce(ck.name, g.key_id) \
                                 ELSE coalesce(wk.name, g.key_id) END AS key_name, \
                            CASE WHEN g.key_kind='client' THEN coalesce(ck.hint, '') \
                                 ELSE coalesce(wk.hint, '') END AS key_hint \
                     FROM access_key_cloud_grants g \
                     JOIN access_key_profiles p ON p.key_kind = g.key_kind AND p.key_id = g.key_id \
                     LEFT JOIN client_keys ck ON g.key_kind = 'client' AND ck.id = g.key_id \
                     LEFT JOIN client_access ca ON g.key_kind = 'client' AND ca.key_id = g.key_id \
                     LEFT JOIN ws_keys wk ON g.key_kind = 'workspace' AND wk.id = g.key_id \
                     LEFT JOIN ws_services ws ON g.key_kind = 'workspace' AND ws.ws = wk.ws AND ws.id = wk.service_id \
                     WHERE g.owner_ws = ?1 AND g.account_id = ?2 \
                       AND p.run_mode = 'unattended' \
                       AND ( \
                         (g.key_kind = 'client' AND ck.id IS NOT NULL AND ck.revoked IS NULL AND ck.expires > unixepoch() AND coalesce(ca.disabled, 0) = 0) \
                         OR \
                         (g.key_kind = 'workspace' AND wk.id IS NOT NULL AND wk.revoked IS NULL AND wk.disabled = 0 AND wk.expires > unixepoch() AND coalesce(ws.disabled, 0) = 0) \
                       )",
                )?;
                let affected: Vec<Value> = stmt
                    .query_map(params![a.ws, a.id], |r| {
                        Ok(json!({
                            "key_kind": r.get::<_, String>(0)?,
                            "key_id": r.get::<_, String>(1)?,
                            "workspace_id": r.get::<_, String>(2)?,
                            "name": r.get::<_, String>(3)?,
                            "hint": r.get::<_, String>(4)?,
                        }))
                    })?
                    .collect::<Result<_, _>>()?;
                json!({
                    "account": load(&tx, &a.ws, &a.id)?,
                    "affected_unattended_keys": affected,
                })
            } else {
                json!({"account":load(&tx,&a.ws,&a.id)?})
            }
        }
    };
    audit(
        &tx,
        actor,
        &a.ws,
        &format!("cloud.{}", change.action),
        &a.id,
        "success",
    )?;
    tx.commit()?;
    Ok(result)
}

fn service(c: &Connection, a: &Account, s: &str) -> AppResult<()> {
    let mut caps = vec!["cloud.sync".to_owned()];
    super::super::iam::service_caps(c, &a.ws, &mut caps)?;
    if caps.is_empty() { return Err(denied()); }
    if !c.query_row("SELECT EXISTS(SELECT 1 FROM ws_services WHERE ws=?1 AND id=?2 AND disabled=0 AND 'cloud.sync' IN(SELECT value FROM json_each(permissions)) AND ?3 IN(SELECT value FROM json_each(group_ids)))",params![a.ws,s,a.group_id],|r|r.get::<_,bool>(0))?{return Err(denied())}
    Ok(())
}
pub(super) fn can_sync(c: &Connection, actor: &Actor, a: &Account) -> AppResult<()> {
    a.live()?;
    if actor.session.is_some() {
        manage(c, actor, a)
    } else {
        if let Some(s) = actor.name.strip_prefix("cloud-service:") {
            if actor.proof.is_some()
                || a.service_id.as_deref() != Some(s)
                || !a.delegated
                || a.interval_secs < 300
            {
                return Err(denied());
            }
            return service(c, a, s);
        }
        require(c, actor, &a.ws, "cloud.sync", Some(&a.group_id))?;
        if !visible(c,actor,&a.ws,&a.ws,&a.id)? { return Err(denied()); }
        if let Some(s) = a.service_id.as_deref() {
            let key = actor.name.strip_prefix("machine:").ok_or_else(denied)?;
            if !c.query_row(
                "SELECT EXISTS(SELECT 1 FROM ws_keys WHERE ws=? AND id=? AND service_id=?)",
                params![a.ws, key, s],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(denied());
            }
        }
        if !a.delegated {
            return Err(AppError::VaultLocked);
        }
        Ok(())
    }
}
pub(super) fn begin(c: &Connection, actor: &Actor, a: &Account, lease: &str) -> AppResult<()> {
    let tx = c.unchecked_transaction()?;
    can_sync(&tx, actor, a)?;
    if tx.execute("UPDATE ws_cloud_accounts SET lease=?1,lease_until=unixepoch()+90,next_sync=unixepoch()+30,scheduled_at=iif(interval_secs>0,unixepoch()+interval_secs,NULL)
        WHERE ws=?2 AND id=?3 AND version=?4 AND enabled=1 AND coalesce(lease_until,0)<=unixepoch() AND next_sync<=unixepoch()
        AND (SELECT count(*) FROM ws_cloud_accounts WHERE ws=?2 AND lease_until>unixepoch())<2",params![lease,a.ws,a.id,a.version])?!=1{return Err(busy())}
    audit(&tx, actor, &a.ws, "cloud.sync", &a.id, "running")?;
    tx.commit()?;
    Ok(())
}
pub(super) fn check(c: &Connection, actor: &Actor, a: &Account, lease: &str) -> AppResult<()> {
    can_sync(c, actor, a)?;
    if !c.query_row("SELECT EXISTS(SELECT 1 FROM ws_cloud_accounts WHERE ws=? AND id=? AND version=? AND lease=? AND lease_until>unixepoch() AND enabled=1 AND (? OR delegated IS NOT NULL))",params![a.ws,a.id,a.version,lease,actor.session.is_some()],|r|r.get::<_,bool>(0))?{return Err(conflict())}
    Ok(())
}
pub(super) fn finish(
    c: &Connection,
    actor: &Actor,
    a: &Account,
    lease: &str,
    result: AppResult<Inventory>,
    started: std::time::Instant,
) -> AppResult<Value> {
    let mut tx = c.unchecked_transaction()?;
    let timing = |error: Option<&str>, detail: Option<&str>| {
        let mut obj = json!({
            "finished_at": Utc::now().timestamp(),
            "duration_ms": started.elapsed().as_millis() as u64,
            "success": error.is_none(),
            "error": error
        });
        if let Some(d) = detail.filter(|s| !s.trim().is_empty()) {
            obj["error_detail"] = json!(d);
        }
        obj
    };
    let published = check(&tx, actor, a, lease).and(result).and_then(|mut inv| {
        inv.summary["_sync"] = timing(None, None);
        let count = inv.items.len();
        let save = tx.savepoint()?;
        publish(&save, a, inv)?;
        save.commit()?;
        Ok(count)
    });
    let output = match published {
        Ok(count) => {
            audit(&tx, actor, &a.ws, "cloud.sync", &a.id, "success")?;
            Ok(json!({"status":"synced","count":count,"version":a.version+1}))
        }
        Err(e) => {
            let safe_detail = crate::ai::redactor::redact_sensitive(e.to_string().trim());
            let truncated_detail: String = safe_detail.chars().take(240).collect();
            let info = timing(Some(e.code()), Some(&truncated_detail));
            tx.execute("UPDATE ws_cloud_accounts SET lease=NULL,lease_until=NULL,status='failed',next_sync=unixepoch()+(30 << min(failures,6)),failures=min(failures+1,6),
                summary=json_set(summary,'$._sync',json(?)) WHERE ws=? AND id=? AND lease=?",params![info.to_string(),a.ws,a.id,lease])?;
            audit(&tx, actor, &a.ws, "cloud.sync", &a.id, "failed")?;
            Err(e)
        }
    };
    tx.commit()?;
    output
}

// The caller holds a transaction. Preserve local IDs and labels. A missed page must never
// reconcile as deletion. Records missing from a complete run remain as historical metadata.
pub(super) fn publish(c: &Connection, a: &Account, inv: Inventory) -> AppResult<()> {
    let mut prior = std::collections::HashMap::new();
    let mut stmt=c.prepare("SELECT i.source_id,r.id,r.name,r.state,i.details FROM ws_cloud_items i JOIN ws_resources r ON i.ws=r.ws AND i.resource=r.id WHERE i.ws=? AND i.account=? AND (r.state!='missing' OR i.source_id IN (SELECT value FROM json_each(?)))")?;
    let keys = json!(inv.items.keys().collect::<Vec<_>>()).to_string();
    let mut rows = stmt.query(params![a.ws, a.id, keys])?;
    while let Some(r) = rows.next()? {
        prior.insert(
            r.get::<_, String>(0)?,
            (
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ),
        );
    }
    let mut add=c.prepare_cached("INSERT INTO ws_resources(ws,id,group_id,kind,name,external_id,state) VALUES (?,?,?,?,?,?,?)")?;
    let mut link = c.prepare_cached(
        "INSERT INTO ws_cloud_items(ws,account,resource,source_id,details) VALUES (?,?,?,?,?)",
    )?;
    for (source, item) in inv.items {
        let details = item.details.to_string();
        if let Some((rid, name, state, old)) = prior.remove(&source) {
            if name != item.name || state != item.state || old != details {
                c.execute("UPDATE ws_resources SET name=?,state=?,updated=unixepoch(),version=version+1 WHERE ws=? AND id=?",params![item.name,item.state,a.ws,rid])?;
                c.execute(
                    "UPDATE ws_cloud_items SET details=? WHERE ws=? AND account=? AND resource=?",
                    params![details, a.ws, a.id, rid],
                )?;
            }
        } else {
            let rid = Uuid::new_v4().to_string();
            let external = format!("{}:{}", a.id, source);
            add.execute(params![
                a.ws, rid, a.group_id, item.kind, item.name, external, item.state
            ])?;
            link.execute(params![a.ws, a.id, rid, source, details])?;
        }
    }
    for (_, (rid, _, state, _)) in prior {
        if state != "missing" {
            c.execute("UPDATE ws_resources SET state='missing',updated=unixepoch(),version=version+1 WHERE ws=? AND id=?",params![a.ws,rid])?;
        }
    }
    c.execute("UPDATE ws_cloud_accounts SET lease=NULL,lease_until=NULL,failures=0,version=version+1,status='synced',last_sync=unixepoch(),next_sync=unixepoch()+30,summary=? WHERE ws=? AND id=?",params![inv.summary.to_string(),a.ws,a.id])?;
    Ok(())
}
