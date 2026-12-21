//! Cloud tools use the same workspace membership and group filters as the Web API.
//! Never serialize credentials or allow caller-chosen base URLs.
use super::super::{access, machine};
use super::*;
use crate::{ai::redactor::redact_sensitive, security::auth::hash_session_token};
use reqwest::Method;
use std::collections::BTreeMap;
pub(in crate::api) use transport::redact_json;
use transport::{GenericSpec, execute_generic, scalar_or_json};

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

fn resolve_actor(c: &Connection, principal: &str, service: bool) -> AppResult<(Actor, String)> {
    if service {
        service_actor(c, principal)
    } else {
        Ok((
            Actor {
                name: principal.into(),
                session: None,
                proof: None,
            },
            "personal".into(),
        ))
    }
}

pub(in crate::api) fn client_cloud_auth(
    c: &Connection,
    digest: &str,
) -> AppResult<(String, bool, bool)> {
    let (actor, ws) = service_actor(c, digest)?;
    let rights = access(c, &actor, &ws)?;
    Ok((
        actor.name["machine:".len()..].into(),
        rights.permits("cloud.read"),
        rights.permits("cloud.write"),
    ))
}

pub(in crate::api) fn client_cloud_accounts(
    c: &Connection,
    principal: &str,
    service: bool,
    can_write: bool,
    args: &Value,
) -> AppResult<Value> {
    client_cloud_inner(c, principal, service, can_write, "cloud_accounts_list", args)
}

#[cfg(test)]
pub(in crate::api) fn client_cloud(
    c: &Connection,
    principal: &str,
    service: bool,
    op: &str,
    args: &Value,
) -> AppResult<Value> {
    client_cloud_inner(c, principal, service, false, op, args)
}

fn client_cloud_inner(
    c: &Connection,
    principal: &str,
    service: bool,
    can_write: bool,
    op: &str,
    args: &Value,
) -> AppResult<Value> {
    let (actor, ws) = resolve_actor(c, principal, service)?;
    if args.get("workspace_id").is_some_and(|w| w != &ws) {
        return Err(denied());
    }
    let result = read(c, &actor, &ws, can_write, op, args);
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

fn safe_note(a: &Account) -> String {
    if a.provider == "netcup" {
        if a.region == "scp" {
            "SCP API".into()
        } else {
            "CCP DNS API".into()
        }
    } else if !a.extra.is_empty() {
        redact_sensitive(&a.extra.join(", "))
    } else {
        String::new()
    }
}

fn read(
    c: &Connection,
    actor: &Actor,
    ws: &str,
    can_write: bool,
    op: &str,
    args: &Value,
) -> AppResult<Value> {
    let mut accounts = store::authorized(c, actor, ws)?;
    if let Some(id) = args.get("account_id") {
        accounts.retain(|a| id == &a.id);
        if accounts.is_empty() {
            let raw = id.as_str().unwrap_or("");
            let in_ws = !raw.is_empty()
                && c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM ws_cloud_accounts WHERE ws=?1 AND id=?2 \
                     UNION ALL SELECT 1 FROM ws_cloud_shares WHERE target_ws=?1 AND account_id=?2)",
                    params![ws, raw],
                    |r| r.get::<_, bool>(0),
                )
                .unwrap_or(false);
            if in_ws {
                return Err(denied());
            }
            let in_other_ws = !raw.is_empty()
                && c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM ws_cloud_accounts WHERE ws!=?1 AND id=?2)",
                    params![ws, raw],
                    |r| r.get::<_, bool>(0),
                )
                .unwrap_or(false);
            if in_other_ws {
                return Err(AppError::Structured {
                    status: axum::http::StatusCode::FORBIDDEN,
                    code: "WORKSPACE_SCOPE".into(),
                    message: "Cloud account belongs to another workspace and is not shared with this workspace".into(),
                    details: json!({"workspace_id": ws, "account_id": raw}),
                });
            }
            return Err(AppError::NotFound("Unknown cloud account_id".into()));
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
        let mut items = stmt
            .query_map(params![ws, ids, kind, limit + 1, offset], |r| {
                let text = |idx| r.get::<_, String>(idx);
                Ok(json!({"id":text(0)?,"name":redact_sensitive(&text(1)?),"provider":text(2)?,
                "account_id":text(3)?,"resource_type":text(4)?,"state":redact_sensitive(&text(5)?)}))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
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
                let effective_write = can_write && a.shared_allow_write.unwrap_or(true);
                let levels: Vec<&str> = if a.live().is_err() {
                    vec![]
                } else if effective_write {
                    vec!["read", "write"]
                } else {
                    vec!["read"]
                };
                json!({
                    "account_id": a.id,
                    "provider": a.provider,
                    "name": redact_sensitive(&a.name),
                    "note": safe_note(a),
                    "region": if a.provider == "cloudflare" { "" } else { &a.region },
                    "provider_account_id": if a.provider == "cloudflare" { &a.account_id } else { "" },
                    "enabled": a.enabled,
                    "unattended": a.delegated,
                    "shared": a.shared,
                    "source_ws": a.source_ws,
                    "allowed_levels": levels,
                    "status": a.status,
                    "last_error": a.last_error,
                    "last_sync": a.last_sync,
                    "resource_count": a.count,
                })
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
    let error = (success == Some(false)).then(|| {
        if let Some(detail) = meta["error_detail"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
        {
            return detail.to_owned();
        }
        match meta["error"].as_str() {
            Some("UPSTREAM_ERROR") => {
                "Cloud request failed. Check region, credentials and provider permissions.".into()
            }
            Some("VAULT_LOCKED") => "Vault locked".into(),
            Some("WORKSPACE_SCOPE") => "Cloud access denied".into(),
            Some("CONFLICT") => "Account changed while syncing".into(),
            _ => "Cloud sync failed".into(),
        }
    });
    json!({"account_id":a.id,"provider":a.provider,"status":a.status,"last_sync":a.last_sync,
        "success":success,"duration_ms":meta["duration_ms"].as_u64(),
        "finished_at":meta["finished_at"].as_i64().or(a.last_sync.filter(|_| success==Some(true))),"error":error})
}

pub(in crate::api) struct CloudCallPlan {
    pub workspace_id: String,
    pub account_id: String,
    pub provider: String,
    pub stamp: String,
    pub delegated: bool,
    pub is_write: bool,
    pub is_high_risk: bool,
    pub audit_details: Value,
    spec: GenericSpec,
}
#[cfg(test)]
impl CloudCallPlan {
    pub(super) fn spec_for_test(&self) -> &GenericSpec {
        &self.spec
    }
}

fn opt_str<'a>(args: &'a Value, field: &str) -> Option<&'a str> {
    args.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn is_dns_label(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_valid_region(s: &str) -> bool {
    (2..=40).contains(&s.len()) && s.contains('-') && is_dns_label(s)
}

fn is_valid_action(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn is_valid_version(s: &str) -> bool {
    s.len() == 10
        && s.as_bytes()[4] == b'-'
        && s.as_bytes()[7] == b'-'
        && s.bytes()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
}

fn is_rpc_read_action(action: &str) -> bool {
    ["Describe", "List", "Get", "Query", "Check"]
        .iter()
        .any(|p| action.starts_with(p))
}

fn is_rpc_high_risk_action(action: &str) -> bool {
    ["Delete", "Terminate", "Release"]
        .iter()
        .any(|p| action.starts_with(p))
}

fn is_netcup_ccp_read_action(action: &str) -> bool {
    let lower = action.to_ascii_lowercase();
    ["info", "list", "get", "describe", "query", "check", "status"]
        .iter()
        .any(|p| lower.starts_with(p))
}

fn is_netcup_ccp_high_risk_action(action: &str) -> bool {
    let lower = action.to_ascii_lowercase();
    ["delete", "terminate", "release", "cancel"]
        .iter()
        .any(|p| lower.starts_with(p))
}

fn parse_method(raw: Option<&str>, default: Method) -> AppResult<Method> {
    match raw {
        None => Ok(default),
        Some("GET") => Ok(Method::GET),
        Some("HEAD") => Ok(Method::HEAD),
        Some("POST") => Ok(Method::POST),
        Some("PUT") => Ok(Method::PUT),
        Some("PATCH") => Ok(Method::PATCH),
        Some("DELETE") => Ok(Method::DELETE),
        _ => Err(AppError::BadRequest(
            "Unsupported HTTP method; use GET, HEAD, POST, PUT, PATCH or DELETE".into(),
        )),
    }
}

pub(super) fn validate_relative_path(raw: &str) -> AppResult<(String, Vec<(String, String)>)> {
    if raw.is_empty()
        || raw.len() > 1024
        || !raw.starts_with('/')
        || raw.starts_with("//")
        || raw.starts_with("/\\")
        || raw.contains("://")
        || raw.contains('@')
        || raw.contains('\\')
        || raw.contains('#')
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AppError::BadRequest(
            "path must be a safe relative API path starting with '/'".into(),
        ));
    }
    let (path_part, query_part) = match raw.split_once('?') {
        Some((p, q)) => {
            if q.contains('?') {
                return Err(AppError::BadRequest("Invalid query string in path".into()));
            }
            (p, Some(q))
        }
        None => (raw, None),
    };
    let lower = path_part.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || path_part
            .split('/')
            .any(|seg| matches!(seg, "." | ".."))
    {
        return Err(AppError::BadRequest(
            "path must not contain traversal or encoded slash segments".into(),
        ));
    }
    let mut query = Vec::new();
    if let Some(q) = query_part {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            query.push((k.into_owned(), v.into_owned()));
        }
    }
    Ok((path_part.to_owned(), query))
}

fn query_pairs(args: &Value) -> AppResult<Vec<(String, String)>> {
    let Some(q) = args.get("query").filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let obj = q
        .as_object()
        .ok_or_else(|| AppError::BadRequest("query must be a JSON object".into()))?;
    let mut out = Vec::with_capacity(obj.len());
    for (k, v) in obj {
        if k.is_empty() || k.len() > 128 || k.chars().any(char::is_control) {
            return Err(AppError::BadRequest("Invalid query parameter key".into()));
        }
        if let Some(s) = scalar_or_json(v) {
            out.push((k.clone(), s));
        }
    }
    Ok(out)
}

fn body_object(args: &Value) -> AppResult<Option<Value>> {
    match args.get("body") {
        None | Some(Value::Null) => Ok(None),
        Some(v) if v.is_object() => Ok(Some(v.clone())),
        _ => Err(AppError::BadRequest("body must be a JSON object".into())),
    }
}

fn aliyun_default_version(service: &str) -> Option<&'static str> {
    Some(match service {
        "ecs" => "2014-05-26",
        "alidns" | "dns" => "2015-01-09",
        "vpc" => "2016-04-28",
        "rds" => "2014-08-15",
        "slb" => "2014-05-15",
        "ram" => "2015-05-01",
        "cdn" => "2018-05-10",
        "dcdn" => "2018-01-15",
        "domain" => "2018-01-29",
        "bssopenapi" => "2017-12-14",
        "swas" => "2020-06-01",
        "sts" => "2015-04-01",
        "cas" => "2020-04-07",
        "cms" => "2019-01-01",
        "ess" => "2014-08-28",
        "cs" => "2015-12-15",
        "esa" => "2024-09-10",
        _ => return None,
    })
}

fn tencent_default_version(service: &str) -> Option<&'static str> {
    Some(match service {
        "cvm" | "cbs" | "vpc" => "2017-03-12",
        "billing" => "2018-07-09",
        "dnspod" => "2021-03-23",
        "lighthouse" => "2020-03-24",
        "clb" => "2018-03-17",
        "cdn" => "2018-06-06",
        "ssl" => "2019-12-05",
        "cam" => "2019-01-16",
        "monitor" => "2018-07-24",
        "tat" => "2020-10-28",
        "teo" => "2022-09-01",
        "cdb" => "2017-03-20",
        "cls" => "2020-10-16",
        _ => return None,
    })
}

fn build_audit_details(account: &Account, args: &Value, is_write: bool, is_high_risk: bool) -> Value {
    let mut details = json!({
        "account_id": account.id,
        "provider": account.provider,
        "operation": if is_write { "write" } else { "read" },
        "high_risk": is_high_risk,
    });
    for field in [
        "method",
        "path",
        "service",
        "action",
        "version",
        "region",
        "request_id",
    ] {
        if let Some(v) = opt_str(args, field) {
            details[field] = json!(redact_sensitive(v));
        }
    }
    for field in ["query", "body"] {
        if let Some(v) = args.get(field).filter(|v| !v.is_null()) {
            let mut copy = v.clone();
            redact_json(&mut copy);
            let serialized = copy.to_string();
            if serialized.len() > 4096 {
                let end = serialized.floor_char_boundary(4096);
                details[field] = json!(format!("{}...[truncated]", &serialized[..end]));
            } else {
                details[field] = copy;
            }
        }
    }
    details
}

pub(super) fn plan_call(account: &Account, args: &Value, stamp: String) -> AppResult<CloudCallPlan> {
    let (spec, is_write, is_high_risk) = match account.provider.as_str() {
        "cloudflare" => {
            if opt_str(args, "service").is_some() {
                return Err(AppError::BadRequest(
                    "Cloudflare does not accept custom service/endpoint hosts; use relative path"
                        .into(),
                ));
            }
            let raw_path = opt_str(args, "path")
                .ok_or_else(|| AppError::BadRequest("Cloudflare requires a relative path".into()))?;
            let (path, mut query) = validate_relative_path(raw_path)?;
            query.extend(query_pairs(args)?);
            let method = parse_method(opt_str(args, "method"), Method::GET)?;
            let is_write = !matches!(method, Method::GET | Method::HEAD);
            let is_high_risk = method == Method::DELETE;
            let body = body_object(args)?;
            if !is_write && body.as_ref().is_some_and(|v| !v.as_object().is_none_or(|m| m.is_empty())) {
                return Err(AppError::BadRequest(
                    "GET/HEAD requests must not include a request body".into(),
                ));
            }
            (
                GenericSpec::Cloudflare {
                    method,
                    path,
                    query,
                    body: if is_write { body } else { None },
                },
                is_write,
                is_high_risk,
            )
        }
        "netcup" if account.region == "scp" => {
            if opt_str(args, "service").is_some() {
                return Err(AppError::BadRequest(
                    "Netcup SCP does not accept custom service/endpoint hosts; use relative path"
                        .into(),
                ));
            }
            let raw_path = opt_str(args, "path")
                .ok_or_else(|| AppError::BadRequest("Netcup SCP requires a relative path".into()))?;
            let (path, mut query) = validate_relative_path(raw_path)?;
            query.extend(query_pairs(args)?);
            let method = parse_method(opt_str(args, "method"), Method::GET)?;
            let is_write = !matches!(method, Method::GET | Method::HEAD);
            let is_high_risk = method == Method::DELETE;
            let body = body_object(args)?;
            if !is_write && body.as_ref().is_some_and(|v| !v.as_object().is_none_or(|m| m.is_empty())) {
                return Err(AppError::BadRequest(
                    "GET/HEAD requests must not include a request body".into(),
                ));
            }
            (
                GenericSpec::NetcupScp {
                    method,
                    path,
                    query,
                    body: if is_write { body } else { None },
                },
                is_write,
                is_high_risk,
            )
        }
        "netcup" => {
            if opt_str(args, "path").is_some() || opt_str(args, "service").is_some() {
                return Err(AppError::BadRequest(
                    "Netcup CCP uses action and body/query; custom path or host is not allowed"
                        .into(),
                ));
            }
            let action = opt_str(args, "action")
                .filter(|a| is_valid_action(a))
                .ok_or_else(|| {
                    AppError::BadRequest("Netcup CCP requires a valid RPC action".into())
                })?;
            if action.eq_ignore_ascii_case("login") || action.eq_ignore_ascii_case("logout") {
                return Err(AppError::BadRequest(
                    "Netcup CCP session login/logout is managed automatically".into(),
                ));
            }
            let is_write = !is_netcup_ccp_read_action(action);
            let is_high_risk = is_netcup_ccp_high_risk_action(action);
            let mut param = match body_object(args)? {
                Some(Value::Object(m)) => m,
                _ => match args.get("query") {
                    Some(Value::Object(m)) => m.clone(),
                    None | Some(Value::Null) => serde_json::Map::new(),
                    _ => return Err(AppError::BadRequest("query must be a JSON object".into())),
                },
            };
            for reserved in ["apikey", "apipassword", "apisessionid", "customernumber"] {
                param.remove(reserved);
            }
            if !param.contains_key("domainname")
                && !account.region.is_empty()
                && action.to_ascii_lowercase().contains("dns")
            {
                param.insert("domainname".into(), json!(account.region));
            }
            (
                GenericSpec::NetcupCcp {
                    action: action.to_owned(),
                    param,
                },
                is_write,
                is_high_risk,
            )
        }
        "aliyun" => {
            let action = opt_str(args, "action")
                .filter(|a| is_valid_action(a))
                .ok_or_else(|| AppError::BadRequest("Aliyun requires a valid Action name".into()))?;
            let raw_service = opt_str(args, "service").unwrap_or("ecs");
            let explicit_region = opt_str(args, "region");
            let (host, service_code, effective_region) = if let Some(prefix) =
                raw_service.strip_suffix(".aliyuncs.com")
            {
                if raw_service.len() > 128
                    || prefix.is_empty()
                    || !prefix.split('.').all(is_dns_label)
                {
                    return Err(AppError::BadRequest(
                        "Aliyun endpoint must be a valid *.aliyuncs.com host".into(),
                    ));
                }
                let code = prefix.split('.').next().unwrap_or("ecs").to_owned();
                let reg = match explicit_region {
                    Some("global") => None,
                    Some(r) => {
                        if !is_valid_region(r) {
                            return Err(AppError::BadRequest("Invalid Aliyun region".into()));
                        }
                        Some(r.to_owned())
                    }
                    None => (!account.region.is_empty()).then(|| account.region.clone()),
                };
                (raw_service.to_owned(), code, reg)
            } else {
                if raw_service.contains('.') || !is_dns_label(raw_service) {
                    return Err(AppError::BadRequest(
                        "Aliyun service must be a service code or *.aliyuncs.com host".into(),
                    ));
                }
                let global_service = matches!(
                    raw_service,
                    "alidns"
                        | "dns"
                        | "ram"
                        | "domain"
                        | "cdn"
                        | "dcdn"
                        | "bssopenapi"
                        | "business"
                        | "cas"
                        | "sts"
                        | "cms"
                        | "esa"
                );
                let (host_region, reg) = match explicit_region {
                    Some("global") => (None, None),
                    Some(r) => {
                        if !is_valid_region(r) {
                            return Err(AppError::BadRequest("Invalid Aliyun region".into()));
                        }
                        (Some(r.to_owned()), Some(r.to_owned()))
                    }
                    None => {
                        if global_service || account.region.is_empty() {
                            (None, None)
                        } else {
                            (Some(account.region.clone()), Some(account.region.clone()))
                        }
                    }
                };
                let host = match host_region {
                    Some(r) => format!("{raw_service}.{r}.aliyuncs.com"),
                    None => format!("{raw_service}.aliyuncs.com"),
                };
                (host, raw_service.to_owned(), reg)
            };
            let version = match opt_str(args, "version") {
                Some(v) if is_valid_version(v) => v.to_owned(),
                Some(_) => {
                    return Err(AppError::BadRequest(
                        "Aliyun version must be in YYYY-MM-DD format".into(),
                    ));
                }
                None => aliyun_default_version(&service_code)
                    .ok_or_else(|| {
                        AppError::BadRequest(
                            "Missing version (YYYY-MM-DD) for this Aliyun service".into(),
                        )
                    })?
                    .to_owned(),
            };
            let (path, inline_query) = match opt_str(args, "path") {
                Some(raw) => validate_relative_path(raw)?,
                None => ("/".to_owned(), Vec::new()),
            };
            let is_roa = path != "/";
            let raw_method = opt_str(args, "method");
            let is_high_risk = raw_method == Some("DELETE") || is_rpc_high_risk_action(action);
            let is_write = is_high_risk
                || !is_rpc_read_action(action)
                || (is_roa && matches!(raw_method, Some("POST" | "PUT" | "PATCH" | "DELETE")));
            let method = parse_method(
                raw_method,
                if is_write { Method::POST } else { Method::GET },
            )?;
            let mut query = BTreeMap::new();
            for (k, v) in inline_query {
                query.insert(k, v);
            }
            for (k, v) in query_pairs(args)? {
                query.insert(k, v);
            }
            let mut body = body_object(args)?;
            if !is_roa && matches!(method, Method::GET | Method::HEAD) {
                if let Some(Value::Object(map)) = body.take() {
                    for (k, v) in map {
                        if let Some(s) = scalar_or_json(&v) {
                            query.insert(k, s);
                        }
                    }
                }
            }
            let body_has_region = body
                .as_ref()
                .and_then(Value::as_object)
                .is_some_and(|m| m.contains_key("RegionId"));
            if !is_roa
                && !query.contains_key("RegionId")
                && !body_has_region
                && let Some(r) = effective_region
            {
                query.insert("RegionId".into(), r);
            }
            (
                GenericSpec::Aliyun {
                    host,
                    path,
                    method,
                    action: action.to_owned(),
                    version,
                    query,
                    body,
                    is_roa,
                },
                is_write,
                is_high_risk,
            )
        }
        "tencent" => {
            if opt_str(args, "path").is_some() {
                return Err(AppError::BadRequest(
                    "Tencent Cloud API 3.0 uses service and action; custom path is not allowed"
                        .into(),
                ));
            }
            let action = opt_str(args, "action")
                .filter(|a| is_valid_action(a))
                .ok_or_else(|| {
                    AppError::BadRequest("Tencent Cloud requires a valid Action name".into())
                })?;
            let raw_service = opt_str(args, "service").unwrap_or("cvm");
            let (host, service_scope) = if let Some(prefix) =
                raw_service.strip_suffix(".tencentcloudapi.com")
            {
                if raw_service.len() > 128
                    || prefix.is_empty()
                    || !prefix.split('.').all(is_dns_label)
                {
                    return Err(AppError::BadRequest(
                        "Tencent endpoint must be a valid *.tencentcloudapi.com host".into(),
                    ));
                }
                let code = prefix.split('.').next().unwrap_or("cvm").to_owned();
                (raw_service.to_owned(), code)
            } else {
                if raw_service.contains('.') || !is_dns_label(raw_service) {
                    return Err(AppError::BadRequest(
                        "Tencent service must be a service code or *.tencentcloudapi.com host"
                            .into(),
                    ));
                }
                (
                    format!("{raw_service}.tencentcloudapi.com"),
                    raw_service.to_owned(),
                )
            };
            let version = match opt_str(args, "version") {
                Some(v) if is_valid_version(v) => v.to_owned(),
                Some(_) => {
                    return Err(AppError::BadRequest(
                        "Tencent version must be in YYYY-MM-DD format".into(),
                    ));
                }
                None => tencent_default_version(&service_scope)
                    .ok_or_else(|| {
                        AppError::BadRequest(
                            "Missing version (YYYY-MM-DD) for this Tencent service".into(),
                        )
                    })?
                    .to_owned(),
            };
            let region = match opt_str(args, "region") {
                Some("global") => None,
                Some(r) => {
                    if !is_valid_region(r) {
                        return Err(AppError::BadRequest("Invalid Tencent region".into()));
                    }
                    Some(r.to_owned())
                }
                None => {
                    let global = matches!(
                        service_scope.as_str(),
                        "billing" | "dnspod" | "cam" | "cdn" | "ssl" | "teo"
                    );
                    if global || account.region.is_empty() {
                        None
                    } else {
                        Some(account.region.clone())
                    }
                }
            };
            let body = match body_object(args)? {
                Some(v) => v,
                None => match args.get("query") {
                    Some(v) if v.is_object() => v.clone(),
                    None | Some(Value::Null) => json!({}),
                    _ => return Err(AppError::BadRequest("query must be a JSON object".into())),
                },
            };
            let is_write = !is_rpc_read_action(action);
            let is_high_risk = is_rpc_high_risk_action(action);
            (
                GenericSpec::Tencent {
                    host,
                    service: service_scope,
                    action: action.to_owned(),
                    version,
                    region,
                    body,
                },
                is_write,
                is_high_risk,
            )
        }
        _ => return Err(denied()),
    };
    if is_write && account.shared_allow_write == Some(false) {
        return Err(AppError::Structured {
            status: axum::http::StatusCode::FORBIDDEN,
            code: "CLIENT_SCOPE".into(),
            message: "Shared cloud account is read-only in this workspace".into(),
            details: json!({
                "account_id": account.id,
                "source_ws": account.source_ws,
                "missing_scope": "cloud.write",
            }),
        });
    }
    let mut audit_details = build_audit_details(account, args, is_write, is_high_risk);
    audit_details["workspace_id"] = json!(account.ws);
    if let Some(ref src) = account.source_ws {
        audit_details["source_workspace_id"] = json!(src);
    }
    Ok(CloudCallPlan {
        workspace_id: account.ws.clone(),
        account_id: account.id.clone(),
        provider: account.provider.clone(),
        stamp,
        delegated: account.delegated,
        is_write,
        is_high_risk,
        audit_details,
        spec,
    })
}

fn load_authorized_account(
    c: &Connection,
    principal: &str,
    service: bool,
    account_id: &str,
) -> AppResult<(Actor, String, Account, String, Option<String>)> {
    let (actor, ws) = resolve_actor(c, principal, service)?;
    let rights = access(c, &actor, &ws)?;
    if !rights.permits("cloud.read") && !rights.permits("cloud.write") {
        return Err(denied());
    }
    let owned: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM ws_cloud_accounts WHERE ws=? AND id=?)",
        params![ws, account_id],
        |r| r.get(0),
    )?;
    let account = if owned {
        let account = store::load(c, &ws, account_id)?;
        if !rights.group(&account.group_id) {
            return Err(denied());
        }
        account
    } else if let Some((owner_ws, target_group_id, allow_write)) = c
        .query_row(
            "SELECT owner_ws, target_group_id, allow_write FROM ws_cloud_shares WHERE target_ws=? AND account_id=?",
            params![ws, account_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, bool>(2)?)),
        )
        .optional()?
    {
        if !rights.group(&target_group_id) {
            return Err(denied());
        }
        let mut account = store::load(c, &owner_ws, account_id)?;
        account.shared = true;
        account.source_ws = Some(owner_ws);
        account.shared_allow_write = Some(allow_write);
        account.shares.clear();
        account
    } else {
        let in_other_ws: bool = c.query_row(
            "SELECT EXISTS(SELECT 1 FROM ws_cloud_accounts WHERE ws!=? AND id=?)",
            params![ws, account_id],
            |r| r.get(0),
        )?;
        if in_other_ws {
            return Err(AppError::Structured {
                status: axum::http::StatusCode::FORBIDDEN,
                code: "WORKSPACE_SCOPE".into(),
                message: "Cloud account belongs to another workspace and is not shared with this workspace".into(),
                details: json!({"workspace_id": ws, "account_id": account_id}),
            });
        }
        return Err(AppError::NotFound(format!(
            "Unknown cloud account_id: {account_id}"
        )));
    };
    if account.live().is_err() {
        return Err(AppError::Structured {
            status: axum::http::StatusCode::FORBIDDEN,
            code: "CLOUD_DISABLED".into(),
            message: "Cloud account is disabled or expired".into(),
            details: json!({"account_id": account.id}),
        });
    }
    let (encrypted, delegated): (String, Option<String>) = c.query_row(
        "SELECT encrypted, delegated FROM ws_cloud_accounts WHERE ws=? AND id=?",
        params![account.ws, account.id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((actor, ws, account, encrypted, delegated))
}

fn account_stamp(account: &Account, encrypted: &str) -> String {
    hash_session_token(&format!("{}:{encrypted}", account.aad()))
}

pub(in crate::api) fn prepare_cloud_call(
    c: &Connection,
    principal: &str,
    service: bool,
    args: &Value,
) -> AppResult<CloudCallPlan> {
    let account_id = opt_str(args, "account_id")
        .ok_or_else(|| AppError::BadRequest("Missing required field: account_id".into()))?;
    let (_, caller_ws, account, encrypted, delegated) =
        load_authorized_account(c, principal, service, account_id)?;
    let stamp = account_stamp(&account, &encrypted);
    let mut plan = plan_call(&account, args, stamp)?;
    plan.workspace_id = caller_ws.clone();
    plan.delegated = delegated.is_some();
    plan.audit_details["workspace_id"] = json!(caller_ws);
    Ok(plan)
}

fn extract_upstream_error(provider: &str, body: &Value) -> Value {
    if provider == "cloudflare"
        && let Some(errors) = body.get("errors").and_then(Value::as_array)
        && !errors.is_empty()
    {
        let summary = errors
            .iter()
            .take(3)
            .map(|e| {
                let code = e["code"].as_i64().unwrap_or(0);
                let msg = e["message"].as_str().unwrap_or("Cloudflare error");
                format!("[{code}] {}", redact_sensitive(msg))
            })
            .collect::<Vec<_>>()
            .join("; ");
        return json!(summary);
    }
    if provider == "tencent"
        && let Some(err) = body.get("Response").and_then(|r| r.get("Error"))
    {
        let code = err["Code"].as_str().unwrap_or("TencentError");
        let msg = err["Message"].as_str().unwrap_or("Tencent Cloud error");
        return json!(format!("[{code}] {}", redact_sensitive(msg)));
    }
    if provider == "aliyun"
        && (body.get("Code").is_some() || body.get("Message").is_some())
    {
        let code = body["Code"].as_str().unwrap_or("AliyunError");
        let msg = body["Message"].as_str().unwrap_or("Aliyun error");
        return json!(format!("[{code}] {}", redact_sensitive(msg)));
    }
    if provider == "netcup" {
        if let Some(msg) = body
            .get("longmessage")
            .or_else(|| body.get("shortmessage"))
            .or_else(|| body.get("message"))
            .and_then(Value::as_str)
        {
            return json!(redact_sensitive(msg));
        }
    }
    if let Some(s) = body.as_str() {
        let clean = redact_sensitive(s);
        let end = if clean.len() <= 512 {
            clean.len()
        } else {
            clean.floor_char_boundary(512)
        };
        return json!(&clean[..end]);
    }
    if let Some(msg) = body
        .get("message")
        .or_else(|| body.get("error"))
        .and_then(Value::as_str)
    {
        return json!(redact_sensitive(msg));
    }
    let raw = redact_sensitive(&body.to_string());
    let end = if raw.len() <= 512 {
        raw.len()
    } else {
        raw.floor_char_boundary(512)
    };
    json!(&raw[..end])
}

pub(super) fn map_cloud_http_result(
    plan: &CloudCallPlan,
    req_id: Option<&str>,
    bounded: transport::BoundedResponse,
) -> AppResult<Value> {
    if bounded.http_status < 400 {
        let mut out = json!({
            "ok": true,
            "outcome": "success",
            "execution_status": "success",
            "workspace_id": plan.workspace_id,
            "account_id": plan.account_id,
            "provider": plan.provider,
            "operation": if plan.is_write { "write" } else { "read" },
            "high_risk": plan.is_high_risk,
            "http_status": bounded.http_status,
            "body": bounded.body,
            "truncated": bounded.truncated,
            "original_bytes": bounded.original_bytes,
            "untrusted": true,
        });
        if let Some(rid) = req_id.filter(|s| !s.is_empty()) {
            out["request_id"] = json!(rid);
        }
        if let Some(returned) = bounded.returned_bytes {
            out["returned_bytes"] = json!(returned);
        }
        if let Some(notice) = bounded.truncation_notice {
            out["truncation_notice"] = json!(notice);
        }
        return Ok(out);
    }

    use axum::http::StatusCode;
    let (status, error_code) = match bounded.http_status {
        400 => (StatusCode::BAD_REQUEST, "UPSTREAM_BAD_REQUEST"),
        401 => (StatusCode::BAD_GATEWAY, "UPSTREAM_UNAUTHORIZED"),
        403 => (StatusCode::FORBIDDEN, "UPSTREAM_FORBIDDEN"),
        404 => (StatusCode::NOT_FOUND, "UPSTREAM_NOT_FOUND"),
        409 => (StatusCode::CONFLICT, "UPSTREAM_CONFLICT"),
        422 => (StatusCode::UNPROCESSABLE_ENTITY, "UPSTREAM_UNPROCESSABLE"),
        429 => (StatusCode::TOO_MANY_REQUESTS, "UPSTREAM_RATE_LIMITED"),
        s if (400..500).contains(&s) => (
            StatusCode::from_u16(s).unwrap_or(StatusCode::BAD_GATEWAY),
            "UPSTREAM_CLIENT_ERROR",
        ),
        _ => (StatusCode::BAD_GATEWAY, "UPSTREAM_SERVER_ERROR"),
    };
    let upstream_error = extract_upstream_error(&plan.provider, &bounded.body);
    let summary = upstream_error
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| format!("Upstream {} API returned HTTP {}: {s}", plan.provider, bounded.http_status))
        .unwrap_or_else(|| format!("Upstream {} API returned HTTP {}", plan.provider, bounded.http_status));
    let mut details = json!({
        "http_status": status.as_u16(),
        "error_code": error_code,
        "execution_status": "failed",
        "upstream_status": bounded.http_status,
        "upstream_error": upstream_error,
        "workspace_id": plan.workspace_id,
        "account_id": plan.account_id,
        "provider": plan.provider,
        "operation": if plan.is_write { "write" } else { "read" },
        "body": bounded.body,
        "truncated": bounded.truncated,
        "original_bytes": bounded.original_bytes,
        "untrusted": true,
    });
    if let Some(rid) = req_id.filter(|s| !s.is_empty()) {
        details["request_id"] = json!(rid);
    }
    if let Some(returned) = bounded.returned_bytes {
        details["returned_bytes"] = json!(returned);
    }
    if let Some(notice) = bounded.truncation_notice {
        details["truncation_notice"] = json!(notice);
    }
    Err(AppError::Structured {
        status,
        code: error_code.into(),
        message: summary,
        details,
    })
}

pub(in crate::api) async fn execute_cloud_call(
    st: &AppState,
    principal: &str,
    service: bool,
    args: &Value,
    expected_stamp: Option<&str>,
) -> AppResult<Value> {
    let account_id = opt_str(args, "account_id")
        .ok_or_else(|| AppError::BadRequest("Missing required field: account_id".into()))?
        .to_owned();
    let req_id = opt_str(args, "request_id").map(str::to_owned);
    let principal_owned = principal.to_owned();
    let args_clone = args.clone();
    let expected = expected_stamp.map(str::to_owned);
    let (actor, caller_ws, account, encrypted, delegated, plan) = st
        .db
        .with_conn(move |c| {
            let (actor, caller_ws, account, encrypted, delegated) =
                load_authorized_account(c, &principal_owned, service, &account_id)?;
            let stamp = account_stamp(&account, &encrypted);
            if expected.as_deref().is_some_and(|exp| exp != stamp) {
                return Err(conflict());
            }
            let mut plan = plan_call(&account, &args_clone, stamp)?;
            plan.workspace_id = caller_ws.clone();
            plan.delegated = delegated.is_some();
            plan.audit_details["workspace_id"] = json!(caller_ws);
            Ok((actor, caller_ws, account, encrypted, delegated, plan))
        })
        .await?;

    // Only attempt Web vault decryption when `st.vault` holds the Web master epoch (not a scoped `svc-*` vault).
    let web_vault_unlocked = st
        .vault
        .epoch()
        .await
        .is_some_and(|e| !e.is_empty() && !e.starts_with("svc-"));
    let plain = if service {
        if let Some(cipher) = delegated {
            account
                .service(st)
                .await?
                .decrypt(account.aad().as_bytes(), &cipher)
                .await
                .map_err(|_| AppError::VaultLocked)?
        } else if web_vault_unlocked {
            st.vault.decrypt(account.aad().as_bytes(), &encrypted).await?
        } else {
            return Err(AppError::VaultLocked);
        }
    } else if web_vault_unlocked {
        st.vault.decrypt(account.aad().as_bytes(), &encrypted).await?
    } else if let Some(cipher) = delegated {
        account
            .service(st)
            .await?
            .decrypt(account.aad().as_bytes(), &cipher)
            .await
            .map_err(|_| AppError::VaultLocked)?
    } else {
        return Err(AppError::VaultLocked);
    };

    let cred: Credential = serde_json::from_str(&plain).map_err(|_| AppError::VaultLocked)?;
    cred.check(&account.provider, account.expires)?;
    cred.matches_region(&account.provider, &account.region)?;

    let response = execute_generic(&cred, &plan.spec).await;
    drop(cred);

    let mapped = match response {
        Ok(bounded) => map_cloud_http_result(&plan, req_id.as_deref(), bounded),
        Err(e) => Err(e),
    };

    if service {
        let ws = caller_ws;
        let aid = account.id.clone();
        let outcome = if mapped.is_ok() { "success" } else { "failed" };
        let _ = st
            .db
            .with_conn(move |c| audit(c, &actor, &ws, "cloud_api_call", &aid, outcome))
            .await;
    }

    mapped
}
