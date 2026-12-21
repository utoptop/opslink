//! Cloud tools use the same workspace membership and group filters as the Web API.
//! Never open the vault, forward provider payloads, or serialize an Account directly.
use super::super::{access, machine};
use super::*;
use crate::ai::redactor::redact_sensitive;

fn service_actor(c: &Connection, digest: &str) -> AppResult<(Actor, String)> {
    let id = machine(c, digest, "client cloud tools")?;
    let ws = c.query_row("SELECT ws FROM ws_keys WHERE id=?", [&id], |r| r.get(0))?;
    Ok((
        Actor {
            name: format!("machine:{id}"),
            session: None,
            proof: Some(digest.into()),
        },
        ws,
    ))
}

pub(in crate::api) fn client_cloud_auth(c: &Connection, digest: &str) -> AppResult<(String, bool)> {
    let (actor, ws) = service_actor(c, digest)?;
    let rights = access(c, &actor, &ws)?;
    Ok((
        actor.name["machine:".len()..].into(),
        rights.permits("cloud.read"),
    ))
}

pub(in crate::api) fn client_cloud(
    c: &Connection,
    principal: &str,
    service: bool,
    op: &str,
    args: &Value,
) -> AppResult<Value> {
    let (actor, ws) = if service {
        service_actor(c, principal)?
    } else {
        (
            Actor {
                name: principal.into(),
                session: None,
                proof: None,
            },
            "personal".into(),
        )
    };
    if args.get("workspace_id").is_some_and(|w| w != &ws) {
        return Err(denied());
    }
    let result = read(c, &actor, &ws, op, args);
    if service {
        audit(
            c,
            &actor,
            &ws,
            op,
            "inventory",
            if result.is_ok() { "success" } else { "failed" },
        )?;
    }
    result
}

fn read(c: &Connection, actor: &Actor, ws: &str, op: &str, args: &Value) -> AppResult<Value> {
    let mut accounts = store::authorized(c, actor, ws)?;
    if let Some(id) = args.get("account_id") {
        accounts.retain(|a| id == &a.id);
        if accounts.is_empty() {
            return Err(denied());
        }
    }
    if let Some(provider) = args.get("provider") {
        accounts.retain(|a| provider == &a.provider);
    }
    if op == "cloud_resources_list" {
        let limit = args["limit"].as_i64().unwrap_or(50);
        let offset = args["offset"].as_i64().unwrap_or(0);
        if !(1..=100).contains(&limit) {
            return Err(AppError::BadRequest("Invalid limit".into()));
        }
        if offset < 0 || offset > i64::MAX - limit {
            return Err(AppError::BadRequest("Invalid offset".into()));
        }
        let kind = args["resource_type"]
            .as_str()
            .map(|k| format!("cloud_{}", k.strip_prefix("cloud_").unwrap_or(k)));
        let ids = json!(accounts.iter().map(|a| &a.id).collect::<Vec<_>>()).to_string();
        let mut stmt = c.prepare_cached(
            "SELECT r.id,r.name,a.provider,a.id,r.kind,r.state
            FROM ws_cloud_items i JOIN ws_cloud_accounts a ON i.ws=a.ws AND i.account=a.id
            JOIN ws_resources r ON r.ws=i.ws AND r.id=i.resource AND r.group_id=a.group_id
            WHERE i.ws=?1 AND i.account IN (SELECT value FROM json_each(?2)) AND r.state!='missing'
            AND (?3 IS NULL OR r.kind=?3) ORDER BY i.account,i.resource LIMIT ?4 OFFSET ?5",
        )?;
        let mut items = stmt.query_map(params![ws, ids, kind, limit+1, offset], |r| {
            let text = |idx| r.get::<_,String>(idx);
            Ok(json!({"id":text(0)?,"name":redact_sensitive(&text(1)?),"provider":text(2)?,
                "account_id":text(3)?,"resource_type":text(4)?,"state":redact_sensitive(&text(5)?)}))
        })?.collect::<rusqlite::Result<Vec<_>>>()?;
        let next = (items.len() > limit as usize).then_some(offset + limit);
        items.truncate(limit as usize);
        return Ok(
            json!({"workspace_id":ws,"items":items,"limit":limit,"offset":offset,"next_offset":next}),
        );
    }
    let projected: Vec<_> = match op {
        "cloud_accounts_list" => accounts
            .iter()
            .map(|a| {
                json!({"account_id":a.id,
            "name":redact_sensitive(&a.name),"provider":a.provider,
            "region":if a.provider=="cloudflare"{""}else{&a.region},
            "enabled":a.enabled,"status":a.status,"last_sync":a.last_sync,"resource_count":a.count})
            })
            .collect(),
        "cloud_sync_status" => accounts.iter().map(sync_status).collect(),
        _ => return Err(denied()),
    };
    Ok(json!({"workspace_id":ws,"accounts":projected}))
}

fn sync_status(a: &Account) -> Value {
    let meta = &a.summary["_sync"];
    let success = meta["success"]
        .as_bool()
        .or_else(|| match a.status.as_str() {
            "failed" => Some(false),
            "synced" => Some(true),
            _ => None,
        });
    let error = (success == Some(false)).then(|| match meta["error"].as_str() {
        Some("UPSTREAM_ERROR") => {
            "Cloud request failed. Check region, credentials and provider permissions."
        }
        Some("VAULT_LOCKED") => "Vault locked",
        Some("WORKSPACE_SCOPE") => "Cloud access denied",
        Some("CONFLICT") => "Account changed while syncing",
        _ => "Cloud sync failed",
    });
    json!({"account_id":a.id,"provider":a.provider,"status":a.status,"last_sync":a.last_sync,
        "success":success,"duration_ms":meta["duration_ms"].as_u64(),
        "finished_at":meta["finished_at"].as_i64().or(a.last_sync.filter(|_| success==Some(true))),"error":error})
}
