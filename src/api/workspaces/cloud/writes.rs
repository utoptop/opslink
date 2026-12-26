//! One provider mutation per reviewed workspace plan. There is no raw provider RPC endpoint.
use super::super::{field, plans, records};
use super::*;
use providers::{Inventory, Operation, Rpc};
use std::net::IpAddr;

pub(super) fn domain(s: &str) -> bool {
    (1..=253).contains(&s.len())
        && s.contains('.')
        && s.split('.').all(|p| {
            (1..=63).contains(&p.len())
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn hex_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}
fn record(v: &Value) -> bool {
    let content = field(v, "content");
    let ok = match field(v, "type") {
        "A" => content
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_ipv4() && ip.to_string() == content),
        "AAAA" => content
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_ipv6() && ip.to_string() == content),
        "CNAME" => {
            domain(content) && content != field(v, "name") && content.parse::<IpAddr>().is_err()
        }
        _ => false,
    };
    ok && domain(field(v, "name"))
        && v["proxied"].is_boolean()
        && (v["ttl"] == 1
            || v["proxied"] == false
                && v["ttl"].as_u64().is_some_and(|n| (60..=86400).contains(&n)))
}
pub(in crate::api::workspaces) fn valid(v: &Value) -> bool {
    let Some(m) = v.as_object() else { return false };
    match field(v, "operation") {
        "dns_create" | "dns_update" => m.len() == 6 && record(v),
        "dns_delete" => m.len() == 1,
        "instance_start" | "instance_stop" | "instance_reboot" => {
            m.len() == 2 && v["acknowledge_charges"] == true
        }
        _ => false,
    }
}
fn normalized_record(name: &str, d: &Value) -> Value {
    json!({"name":name,"type":d["type"],"ttl":d["ttl"],"proxied":d["proxied"],
        "content":if d["type"]=="CNAME"{&d["cname"]}else{&d["address"]}})
}
fn instance_id(provider: &str, id: &str) -> bool {
    match provider {
        "aliyun" | "tencent" => id
            .strip_prefix(if provider == "aliyun" { "i-" } else { "ins-" })
            .is_some_and(|s| {
                !s.is_empty()
                    && s.len() <= 64
                    && s.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            }),
        "netcup" => id
            .parse::<i32>()
            .is_ok_and(|n| n > 0 && id == n.to_string()),
        _ => false,
    }
}
fn desired_state(provider: &str, start: bool) -> &'static str {
    match (provider, start) {
        ("aliyun", true) => "Running",
        ("aliyun", false) => "Stopped",
        ("netcup", false) => "SHUTOFF",
        (_, true) => "RUNNING",
        _ => "STOPPED",
    }
}
pub(in crate::api::workspaces) fn preview(
    c: &Connection,
    w: &str,
    r: &Value,
    v: &Value,
) -> AppResult<Value> {
    if !valid(v) {
        return Err(bad());
    }
    // Bind the review to a successful inventory version AND the concrete provider resource.
    let (account,source,raw)=c.query_row("SELECT i.account,i.source_id,i.details FROM ws_cloud_items i JOIN ws_cloud_accounts a ON a.ws=i.ws AND a.id=i.account
        WHERE i.ws=? AND i.resource=? AND a.group_id=? AND a.status='synced' AND a.last_sync IS NOT NULL",
        params![w,field(r,"id"),field(r,"group_id")],|row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,String>(2)?)))
        .optional()?.ok_or_else(denied)?;
    let a = store::load(c, w, &account)?;
    a.live()?;
    if r["state"] == "missing" {
        return Err(conflict());
    }
    let details: Value = serde_json::from_str(&raw)?;
    let mut before = Value::Null;
    let mut after = Value::Null;
    let op = field(v, "operation");
    check_supported(&a, op)?;
    match a.provider.as_str() {
        "cloudflare" => {
            let zone = field(&details, "zone_id");
            if !hex_id(zone) {
                return Err(bad());
            }
            let name = field(r, "name");
            let n = field(v, "name");
            if op == "dns_create" {
                if r["kind"] != "cloud_domain"
                    || source != format!("cloud_domain:{zone}")
                    || r["state"] != "active"
                    || !(n == name || n.ends_with(&format!(".{name}")))
                {
                    return Err(bad());
                }
            } else if matches!(op, "dns_update" | "dns_delete") {
                let current = normalized_record(name, &details);
                if r["kind"] != "cloud_dns"
                    || !source
                        .strip_prefix(&format!("cloud_dns:{zone}:"))
                        .is_some_and(hex_id)
                    || !record(&current)
                    || details["modified_on"].is_null()
                    || op == "dns_update" && (n != name || v["type"] != current["type"])
                {
                    return Err(bad());
                }
                before = current;
            } else {
                return Err(bad());
            }
            if op != "dns_delete" {
                after = v.clone();
                after.as_object_mut().ok_or_else(bad)?.remove("operation");
                if before == after {
                    return Err(conflict());
                }
            }
        }
        "netcup" | "aliyun" | "tencent" => {
            let id = field(&details, "instance_id");
            let start = op == "instance_start";
            if !op.starts_with("instance_")
                || r["kind"] != "cloud_instance"
                || !instance_id(&a.provider, id)
                || source != format!("cloud_instance:{id}")
                || r["state"] != desired_state(&a.provider, !start)
            {
                return Err(bad());
            }
            before = json!({"state":r["state"]});
            after = json!({"state":desired_state(&a.provider,op!="instance_stop")});
        }
        _ => return Err(denied()),
    }
    Ok(
        json!({"account":a.id,"account_name":a.name,"provider":a.provider,"region":a.region,
        "version":a.version,"source":source,"previous_modified":details["modified_on"],
        "operation":op,"before":before,"after":after}),
    )
}

fn check_supported(a: &Account, operation: &str) -> AppResult<()> {
    if !mode(&a.provider, &a.region)?
        .workspace_writes
        .contains(&operation)
    {
        return Err(bad());
    }
    Ok(())
}

fn check_current(inv: &Inventory, change: &Value) -> AppResult<()> {
    let item = inv
        .items
        .get(field(change, "source"))
        .ok_or_else(conflict)?;
    let same = match field(change, "operation") {
        "dns_create" => {
            let name = field(&change["after"], "name");
            let zone = field(&item.details, "zone_id");
            item.state == "active"
                && (name == item.name || name.ends_with(&format!(".{}", item.name)))
                && !inv.items.values().any(|i| {
                    i.kind == "cloud_dns" && i.details["zone_id"] == zone && i.name == name
                })
        }
        "dns_update" | "dns_delete" => {
            normalized_record(&item.name, &item.details) == change["before"]
                && item.details["modified_on"] == change["previous_modified"]
        }
        _ => item.state == field(&change["before"], "state"),
    };
    if !same {
        return Err(conflict());
    }
    Ok(())
}
fn operation(change: &Value) -> AppResult<Operation> {
    let source = field(change, "source");
    let op = field(change, "operation");
    let (_, target) = source.split_once(':').ok_or_else(bad)?;
    let after = &change["after"];
    let start = op == "instance_start";
    let stop = op == "instance_stop";
    match field(change, "provider") {
        "cloudflare" if op == "dns_create" && hex_id(target) => Ok(Operation::DnsCreate(
            format!("/zones/{target}/dns_records"),
            after.clone(),
        )),
        "cloudflare" => {
            let (zone, id) = target
                .split_once(':')
                .filter(|(zone, id)| hex_id(zone) && hex_id(id))
                .ok_or_else(bad)?;
            let path = format!("/zones/{zone}/dns_records/{id}");
            match op {
                "dns_delete" => Ok(Operation::DnsDelete(path)),
                "dns_update" => Ok(Operation::DnsUpdate(path, after.clone())),
                _ => Err(bad()),
            }
        }
        "aliyun" => {
            let mut args = vec![("InstanceId", target.to_owned())];
            let action = if start {
                "StartInstance"
            } else if stop {
                args.push(("ForceStop", "false".into()));
                args.push(("StoppedMode", "KeepCharging".into()));
                "StopInstance"
            } else {
                args.push(("ForceStop", "false".into()));
                "RebootInstance"
            };
            Ok(Operation::Alibaba(action, args))
        }
        "tencent" => {
            let mut body = json!({"InstanceIds":[target]});
            let action = if start {
                "StartInstances"
            } else if stop {
                body["StopType"] = json!("SOFT");
                body["StoppedMode"] = json!("KEEP_CHARGING");
                "StopInstances"
            } else {
                body["StopType"] = json!("SOFT");
                "RebootInstances"
            };
            Ok(Operation::Tencent("cvm", action, body))
        }
        "netcup" if start || stop => Ok(Operation::ScpPower(
            target.parse().map_err(|_| bad())?,
            start,
        )),
        _ => Err(bad()),
    }
}
fn acknowledged(change: &Value, reply: &Value) -> AppResult<String> {
    let source = field(change, "source");
    match field(change, "provider") {
        "cloudflare" => {
            let id = field(&reply["result"], "id");
            if reply["success"] != true || !hex_id(id) {
                return Err(upstream());
            }
            if change["operation"] == "dns_create" {
                let zone = source.strip_prefix("cloud_domain:").ok_or_else(shape)?;
                return Ok(format!("cloud_dns:{zone}:{id}"));
            }
            if source.rsplit(':').next() != Some(id) {
                return Err(shape());
            }
        }
        "aliyun" if reply["Code"].is_null() && reply["RequestId"].is_string() => {}
        "tencent"
            if reply["Response"]["Error"].is_null()
                && reply["Response"]["RequestId"].is_string() => {}
        "netcup"
            if reply.is_null()
                || reply.is_object()
                    && !matches!(field(reply, "state"), "ERROR" | "CANCELED" | "ROLLBACK") => {}
        _ => return Err(upstream()),
    }
    Ok(source.to_owned())
}
fn verified(change: &Value, inv: &Inventory, source: &str, transition: bool) -> bool {
    let current = inv.items.get(source);
    match field(change, "operation") {
        "dns_delete" => {
            current.is_none()
                && source
                    .split(':')
                    .nth(1)
                    .is_some_and(|zone| inv.items.contains_key(&format!("cloud_domain:{zone}")))
        }
        "dns_create" | "dns_update" => {
            current.is_some_and(|v| normalized_record(&v.name, &v.details) == change["after"])
        }
        op => current.is_some_and(|i| {
            i.state == field(&change["after"], "state") && (op != "instance_reboot" || transition)
        }),
    }
}

// Recovery and post-dispatch failures must not leave the last inventory eligible
// for another change. Re-check the lease so a newer sync can never be invalidated.
pub(in crate::api::workspaces) fn release(
    c: &Connection,
    w: &str,
    id: &str,
    sent: bool,
) -> AppResult<()> {
    c.execute("UPDATE ws_cloud_accounts SET lease=NULL,lease_until=NULL,version=version+?1,status=iif(?1,'failed',status) WHERE ws=?2 AND lease=?3",
        params![sent,w,id])?;
    Ok(())
}

fn guard(c: &Connection, w: &str, id: &str) -> AppResult<Value> {
    let p = plans::one(c, w, id)?;
    if p["status"] != "running" || p["action"] != "cloud" {
        return Err(conflict());
    }
    plans::verify(c, w, &p, true)?;
    Ok(p)
}
struct Reviewed<'a> {
    st: &'a AppState,
    account: &'a Account,
    credential: &'a Credential,
    id: &'a str,
    client: reqwest::Client,
    sent: bool,
    count: usize,
}
fn check_lease(c: &Connection, a: &Account, id: &str) -> AppResult<()> {
    if !c.query_row("SELECT EXISTS(SELECT 1 FROM ws_cloud_accounts WHERE ws=? AND id=? AND version=? AND lease=? AND lease_until>unixepoch())",
        params![a.ws,a.id,a.version,id],|r|r.get::<_,bool>(0))?{return Err(conflict())}
    Ok(())
}
impl Rpc for Reviewed<'_> {
    async fn call(&mut self, op: Operation) -> AppResult<Value> {
        if self.count >= 100 {
            return Err(busy());
        }
        if self.count != 0 {
            tokio::time::sleep(Duration::from_millis(125)).await
        }
        self.count += 1;
        let write = op.writes();
        if write && self.sent {
            return Err(conflict());
        }
        let req = transport::build(
            &self.client,
            self.credential,
            &self.account.region,
            &op,
            Utc::now(),
            Uuid::new_v4().to_string(),
        )?;
        let (a, key) = (self.account.clone(), self.id.to_string());
        self.st.db.with_conn(move|c|{
            let tx=c.unchecked_transaction()?;
            check_lease(&tx,&a,&key)?;
            guard(&tx,&a.ws,&key)?;
            if write {
                if tx.execute("UPDATE ws_plans SET result='{\"sent\":true}' WHERE ws=? AND id=? AND status='running' AND result IS NULL",
                    params![a.ws,key])?!=1{return Err(conflict())}
                records::append(&tx,"worker",&a.ws,"cloud.write",&key,"dispatching")?;
            }
            tx.commit()?;
            Ok(())
        }).await?;
        if !self.st.vault.is_unlocked().await {
            return Err(AppError::VaultLocked);
        }
        self.sent |= write;
        let response = req.send().await.map_err(|_| upstream())?;
        transport::decode(response).await
    }
}
pub(super) async fn apply(
    a: &Account,
    cred: &Credential,
    rpc: &mut impl Rpc,
    change: &Value,
) -> AppResult<Inventory> {
    if field(change, "provider") != a.provider
        || change
            .get("region")
            .is_some_and(|region| region.as_str() != Some(a.region.as_str()))
    {
        return Err(conflict());
    }
    check_supported(a, field(change, "operation"))?;
    let prior = providers::collect(a, rpc).await?;
    prior.reject_echo(cred)?;
    check_current(&prior, change)?;
    drop(prior);
    let reply = rpc.call(operation(change)?).await?;
    let source = acknowledged(change, &reply)?;
    let mut transition = false;
    for attempt in 0..6 {
        if attempt != 0 {
            tokio::time::sleep(Duration::from_secs(3)).await
        }
        let fresh = providers::collect(a, rpc).await?;
        fresh.reject_echo(cred)?;
        if verified(change, &fresh, &source, transition) {
            return Ok(fresh);
        }
        transition |= fresh
            .items
            .get(&source)
            .is_some_and(|i| matches!(i.state.as_str(), "Starting" | "Stopping" | "REBOOTING"));
    }
    Err(conflict())
}
pub(in crate::api::workspaces) async fn execute(st: &AppState, w: &str, id: &str) -> AppResult<()> {
    let _slot = SYNC.try_acquire().map_err(|_| busy())?;
    let (ws, key) = (w.to_owned(), id.to_owned());
    let (a, cipher, change) = st
        .db
        .with_conn(move |c| {
            let p = guard(c, &ws, &key)?;
            let change = p["plan"]["diff"][0]["cloud"].clone();
            let a = store::load(c, &ws, field(&change, "account"))?;
            let cipher: String = c.query_row(
                "SELECT encrypted FROM ws_cloud_accounts WHERE ws=? AND id=?",
                params![ws, a.id],
                |r| r.get(0),
            )?;
            Ok((a, cipher, change))
        })
        .await?;
    let cred: Credential = {
        let raw = st.vault.decrypt(a.aad().as_bytes(), &cipher).await?;
        serde_json::from_str(&raw).map_err(|_| AppError::VaultLocked)?
    };
    cred.check(&a.provider, &a.region, a.expires)?;
    let client = transport::client()?;
    let (account, key) = (a.clone(), id.to_owned());
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        guard(&tx,&account.ws,&key)?;
        if tx.execute("UPDATE ws_cloud_accounts SET lease=?,lease_until=unixepoch()+120 WHERE ws=? AND id=? AND version=? AND coalesce(lease_until,0)<=unixepoch()",
            params![key,account.ws,account.id,account.version])?!=1{return Err(busy())}
        tx.commit()?;
        Ok(())
    }).await?;
    let mut rpc = Reviewed {
        st,
        account: &a,
        credential: &cred,
        id,
        client,
        sent: false,
        count: 0,
    };
    let outcome =
        tokio::time::timeout(Duration::from_secs(90), apply(&a, &cred, &mut rpc, &change))
            .await
            .unwrap_or_else(|_| Err(upstream()));
    let sent = rpc.sent;
    drop(cred);
    let key = id.to_owned();
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        let outcome=guard(&tx,&a.ws,&key).and_then(|_|check_lease(&tx,&a,&key)).and(outcome);
        let (status,result)=match outcome{
            Ok(inv)=>{
                store::publish(&tx,&a,inv)?;
                ("success",json!({"sent":true,"verified":true,"effect":"provider_write","account_version":a.version+1}))
            }
            Err(e)=>{
                // Any ambiguous send invalidates the old snapshot until a fresh read.
                release(&tx,&a.ws,&key,sent)?;
                (if sent{"unknown"}else{"failed"},json!({"paused":true,"verified":false,"sent":sent,"code":e.code()}))
            }
        };
        records::append(&tx,"worker",&a.ws,"cloud.write",&key,status)?;
        plans::finish(&tx,&a.ws,&key,status,result)?;
        tx.commit()?;
        Ok(())
    }).await
}
