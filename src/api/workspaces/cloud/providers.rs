//! Fixed operations with provider-specific request and response projection. Untrusted provider data is projected onto allowlisted fields.
use super::*;
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

pub(super) enum Operation {
    Cloudflare(String),
    DnsCreate(String, Value),
    DnsUpdate(String, Value),
    DnsDelete(String),
    Scp(String),
    ScpPower(i32, bool),
    Netcup(&'static str, Option<Zeroizing<String>>),
    Alibaba(&'static str, Vec<(&'static str, String)>),
    Tencent(&'static str, &'static str, Value),
}
impl Operation {
    pub(super) fn writes(&self) -> bool {
        matches!(
            self,
            Self::DnsCreate(..)
                | Self::DnsUpdate(..)
                | Self::DnsDelete(..)
                | Self::ScpPower(..)
                | Self::Alibaba("StartInstance" | "StopInstance" | "RebootInstance", _)
                | Self::Tencent(
                    "cvm",
                    "StartInstances" | "StopInstances" | "RebootInstances",
                    _
                )
        )
    }
}
pub(super) trait Rpc {
    async fn call(&mut self, op: Operation) -> AppResult<Value>;
}
pub(super) struct Item {
    pub kind: &'static str,
    pub name: String,
    pub state: String,
    pub details: Value,
}
pub(super) struct Inventory {
    pub items: BTreeMap<String, Item>,
    pub summary: Value,
}
impl Inventory {
    fn push(
        &mut self,
        kind: &'static str,
        id: &str,
        name: &str,
        state: &str,
        details: Value,
    ) -> AppResult<()> {
        let source = format!("{kind}:{id}");
        if source.len() > 512
            || name.len() > 384
            || state.len() > 64
            || state == "missing"
            || id.is_empty()
            || source
                .chars()
                .chain(name.chars())
                .chain(state.chars())
                .any(char::is_control)
            || details.to_string().len() > 2048
        {
            return Err(shape());
        }
        let name = crate::ai::redactor::redact_sensitive(name);
        let item = Item {
            kind,
            name,
            state: state.to_owned(),
            details,
        };
        if let Some(old) = self.items.get(&source) {
            // A VPC is often attached to multiple instances. Duplicate page entries are unsafe.
            if kind == "cloud_network" && old.details == item.details {
                return Ok(());
            }
            return Err(shape());
        }
        if self.items.len() >= MAX_RESOURCES {
            return Err(shape());
        }
        self.items.insert(source, item);
        Ok(())
    }
    pub(super) fn reject_echo(&self, credentials: &Credential) -> AppResult<()> {
        if self.items.iter().any(|(id, i)| {
            credentials.contains(id)
                || credentials.contains(&i.name)
                || credentials.contains(&i.state)
                || credentials.contains(&i.details.to_string())
        }) {
            return Err(shape());
        }
        Ok(())
    }
}
fn text(v: &Value) -> AppResult<&str> {
    v.as_str()
        .filter(|s| !s.is_empty() && s.len() <= 384 && !s.chars().any(char::is_control))
        .ok_or_else(shape)
}
fn rows(v: &Value) -> AppResult<&[Value]> {
    v.as_array().map(Vec::as_slice).ok_or_else(shape)
}
fn field(v: &Value) -> Option<&str> {
    text(v).ok().filter(|s| {
        s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_/".contains(&b))
    })
}
fn ip(v: &Value) -> Option<IpAddr> {
    v.as_str()?.parse().ok()
}
fn encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}
fn has(a: &Account, k: &str) -> bool {
    a.extra.iter().any(|s| s == k)
}

pub(super) async fn collect(a: &Account, rpc: &mut impl Rpc) -> AppResult<Inventory> {
    let mut inv = Inventory {
        items: BTreeMap::new(),
        summary: json!({}),
    };
    match a.provider.as_str() {
        "cloudflare" => cloudflare(a, rpc, &mut inv).await?,
        "netcup" if a.region == "scp" => scp(rpc, &mut inv).await?,
        "netcup" => netcup(a, rpc, &mut inv).await?,
        "aliyun" => alibaba(a, rpc, &mut inv).await?,
        "tencent" => tencent(a, rpc, &mut inv).await?,
        _ => return Err(bad()),
    };
    let mut counts = BTreeMap::new();
    for i in inv.items.values() {
        *counts.entry(i.kind).or_insert(0usize) += 1;
    }
    inv.summary["counts"] = json!(counts);
    if has(a, "disks") {
        // Null if any disk lacks a usable capacity. Never count unknowns as zero.
        let size = inv
            .items
            .values()
            .filter(|v| v.kind == "cloud_disk")
            .try_fold(0u64, |sum, v| {
                sum.checked_add(v.details["size_gib"].as_u64()?)
            });
        inv.summary["allocated_disk_gib"] = json!(size);
    }
    Ok(inv)
}

async fn cf_page(rpc: &mut impl Rpc, path: String) -> AppResult<Value> {
    let hint = transport::cloudflare_permission_hint(&path);
    let v = rpc.call(Operation::Cloudflare(path)).await?;
    if v["success"] != true || !v["result"].is_array() && !v["result"].is_object() {
        let detail = transport::extract_cloudflare_error(&v, hint);
        return Err(AppError::Upstream(detail));
    }
    Ok(v)
}
fn next_cf(v: &Value, page: u64, size: u64) -> AppResult<bool> {
    let info = &v["result_info"];
    let count = rows(&v["result"])?.len() as u64;
    if info["page"].as_u64().is_some_and(|p| p != page)
        || info["count"].as_u64().is_some_and(|n| n != count)
    {
        return Err(shape());
    }
    if let Some(total) = info["total_count"].as_u64() {
        if total > (MAX_RESOURCES as u64)
            || count > size
            || count != (total.saturating_sub((page - 1) * size)).min(size)
        {
            return Err(shape());
        }
        return Ok(page * size < total);
    }
    if let Some(pages) = info["total_pages"].as_u64() {
        if count == 0 && pages > page {
            return Err(shape());
        }
        return Ok(page < pages);
    }
    Ok(count >= size)
}
async fn cloudflare(a: &Account, rpc: &mut impl Rpc, inv: &mut Inventory) -> AppResult<()> {
    let filter = if a.account_id.is_empty() {
        String::new()
    } else {
        format!("&account.id={}", a.account_id)
    };
    let mut page = 1;
    loop {
        let v = cf_page(rpc, format!("/zones?per_page=50&page={page}{filter}")).await?;
        for zone in rows(&v["result"])? {
            let id = text(&zone["id"])?;
            if id.len() != 32
                || !id.bytes().all(|b| b.is_ascii_hexdigit())
                || !a.account_id.is_empty() && zone["account"]["id"] != a.account_id
            {
                return Err(shape());
            }
            let domain = text(&zone["name"])?;
            inv.push(
                "cloud_domain",
                id,
                domain,
                field(&zone["status"]).unwrap_or("unknown"),
                json!({"zone_id":id}),
            )?;
            let mut p = 1;
            loop {
                let data = cf_page(
                    rpc,
                    format!("/zones/{id}/dns_records?per_page=100&page={p}"),
                )
                .await?;
                for rec in rows(&data["result"])? {
                    let ty = field(&rec["type"]).ok_or_else(shape)?;
                    let address = if matches!(ty, "A" | "AAAA") {
                        ip(&rec["content"])
                    } else {
                        None
                    };
                    inv.push("cloud_dns",&format!("{id}:{}",text(&rec["id"])?),text(&rec["name"])?,"discovered",
                        json!({"zone_id":id,"type":ty,"address":address,
                     "cname":if ty=="CNAME" { text(&rec["content"]).ok().filter(|s|super::writes::domain(s)) } else { None },
                     "ttl":rec["ttl"].as_u64(),"proxied":rec["proxied"].as_bool(),"modified_on":field_date(&rec["modified_on"])}))?;
                }
                if !next_cf(&data, p, 100)? {
                    break;
                }
                p += 1;
            }
        }
        if !next_cf(&v, page, 50)? {
            break;
        }
        page += 1;
    }
    if has(a, "r2") {
        let mut cursor = String::new();
        let mut seen = HashSet::new();
        loop {
            let v = cf_page(
                rpc,
                format!("/accounts/{}/r2/buckets?per_page=100{cursor}", a.account_id),
            )
            .await?;
            for bucket in rows(&v["result"]["buckets"])? {
                let name = text(&bucket["name"])?;
                inv.push("cloud_bucket",name,name,"discovered",json!({"location":field(&bucket["location"]),"storage_class":field(&bucket["storage_class"])}))?;
            }
            let Some(next) = v["result_info"]["cursor"]
                .as_str()
                .filter(|s| !s.is_empty())
            else {
                break;
            };
            if next.len() > 2048 || !seen.insert(next.to_owned()) {
                return Err(shape());
            }
            cursor = format!("&cursor={}", encode(next));
        }
    }
    Ok(())
}

fn field_date(v: &Value) -> Option<&str> {
    v.as_str()
        .filter(|s| chrono::DateTime::parse_from_rfc3339(s).is_ok())
}
async fn scp(rpc: &mut impl Rpc, inv: &mut Inventory) -> AppResult<()> {
    let mut offset = 0;
    loop {
        let batch = rpc
            .call(Operation::Scp(format!(
                "/servers?limit=100&offset={offset}"
            )))
            .await?;
        let servers = rows(&batch)?;
        for server in servers {
            let id = server["id"]
                .as_i64()
                .and_then(|x| i32::try_from(x).ok())
                .filter(|i| *i > 0)
                .ok_or_else(shape)?;
            let v = rpc
                .call(Operation::Scp(format!(
                    "/servers/{id}?loadServerLiveInfo=true"
                )))
                .await?;
            if v["id"] != id {
                return Err(shape());
            }
            let name = text(&v["nickname"]).or_else(|_| text(&v["name"]))?;
            let live = &v["serverLiveInfo"];
            let state = if v["disabled"] == true {
                "disabled"
            } else {
                field(&live["state"]).unwrap_or("unknown")
            };
            let mut ips = std::collections::BTreeSet::new();
            for addr in v["ipv4Addresses"].as_array().into_iter().flatten() {
                if let Some(x) = ip(&addr["ip"]) {
                    ips.insert(x);
                }
            }
            for addr in v["ipv6Addresses"].as_array().into_iter().flatten() {
                if let (Some(IpAddr::V6(ip)), Some(n)) = (
                    ip(&addr["networkPrefix"]),
                    addr["networkPrefixLength"].as_u64().filter(|n| *n <= 128),
                ) {
                    let cidr = format!("{ip}/{n}");
                    inv.push(
                        "cloud_network",
                        &format!("{id}:{cidr}"),
                        &cidr,
                        "attached",
                        json!({"instance_id":id.to_string()}),
                    )?;
                }
            }
            for address in &ips {
                inv.push(
                    "cloud_ip",
                    &format!("{id}:{address}"),
                    &address.to_string(),
                    "attached",
                    json!({"instance_id":id.to_string()}),
                )?;
            }
            inv.push("cloud_instance",&id.to_string(),name,state,json!({"instance_id":id.to_string(),"addresses":ips,"cpu":live["cpuCount"].as_u64(),"ram_mib":live["maxServerMemoryInMiB"].as_u64(),"ssh":"pending_authorization"}))?;
        }
        if servers.len() < 100 {
            return Ok(());
        }
        offset += servers.len();
    }
}
async fn netcup(a: &Account, rpc: &mut impl Rpc, inv: &mut Inventory) -> AppResult<()> {
    let mut login = rpc.call(Operation::Netcup("login", None)).await?;
    if login["status"] != "success" {
        return Err(upstream());
    }
    let Value::String(token) = login["responsedata"]["apisessionid"].take() else {
        return Err(shape());
    };
    let token = Zeroizing::new(token);
    if token.is_empty() || token.len() > 512 {
        return Err(shape());
    }
    let response = rpc
        .call(Operation::Netcup("infoDnsRecords", Some(token.clone())))
        .await;
    // Close even if reading failed. Transport still enforces revocation on every call.
    let logout = rpc
        .call(Operation::Netcup("logout", Some(token.clone())))
        .await?;
    let v = response?;
    if v["status"] != "success" || logout["status"] != "success" {
        return Err(upstream());
    }
    inv.push(
        "cloud_domain",
        &a.region,
        &a.region,
        "discovered",
        json!({}),
    )?;
    for rec in rows(&v["responsedata"]["dnsrecords"])? {
        let id = if let Some(n) = rec["id"].as_u64() {
            n.to_string()
        } else {
            text(&rec["id"])?.to_owned()
        };
        let host = text(&rec["hostname"])?;
        if id.contains(token.as_str()) || host.contains(token.as_str()) {
            return Err(shape());
        }
        let ty = field(&rec["type"]).ok_or_else(shape)?;
        let name = if host == "@" {
            a.region.clone()
        } else {
            format!("{host}.{}", a.region)
        };
        let address = if matches!(ty, "A" | "AAAA") {
            ip(&rec["destination"])
        } else {
            None
        };
        inv.push(
            "cloud_dns",
            &id,
            &name,
            "discovered",
            json!({"type":ty,"address":address}),
        )?;
    }
    Ok(())
}

fn compute_item(inv: &mut Inventory, v: &Value, ali: bool, disk: bool) -> AppResult<()> {
    let (key, name, field_state) = match (disk, ali) {
        (true, true) => ("DiskId", "DiskName", "Status"),
        (false, true) => ("InstanceId", "InstanceName", "Status"),
        (true, false) => ("DiskId", "DiskName", "DiskState"),
        (false, false) => ("InstanceId", "InstanceName", "InstanceState"),
    };
    let id = field(&v[key]).ok_or_else(shape)?;
    let name = text(&v[name]).unwrap_or(id);
    let state = field(&v[field_state]).unwrap_or("unknown");
    if disk {
        return inv.push("cloud_disk",id,name,state,json!({"size_gib":v[if ali{"Size"}else{"DiskSize"}].as_u64(),"instance_id":field(&v["InstanceId"])}));
    }
    let network = if ali {
        field(&v["VpcAttributes"]["VpcId"])
    } else {
        field(&v["VirtualPrivateCloud"]["VpcId"])
    };
    if let Some(vpc) = network {
        inv.push("cloud_network", vpc, vpc, "attached", json!({"vpc_id":vpc}))?;
    }
    let addresses = if ali {
        [
            &v["PublicIpAddress"]["IpAddress"],
            &v["VpcAttributes"]["PrivateIpAddress"]["IpAddress"],
            &v["InnerIpAddress"]["IpAddress"],
            &v["EipAddress"]["IpAddress"],
        ]
    } else {
        [
            &v["PublicIpAddresses"],
            &v["PrivateIpAddresses"],
            &v["IPv6Addresses"],
            &v["Ipv6Addresses"],
        ]
    };
    let mut ips = std::collections::BTreeSet::new();
    for group in addresses {
        if let Some(address) = ip(group) {
            ips.insert(address);
        }
        if let Some(many) = group.as_array() {
            ips.extend(many.iter().filter_map(ip))
        }
    }
    for address in &ips {
        inv.push(
            "cloud_ip",
            &format!("{id}:{address}"),
            &address.to_string(),
            "attached",
            json!({"instance_id":id,"vpc_id":network}),
        )?;
    }
    inv.push("cloud_instance",id,name,state,json!({"instance_id":id,"vpc_id":network,"addresses":ips,"instance_type":field(&v["InstanceType"]),"ssh":"pending_authorization"}))
}

async fn alibaba(a: &Account, rpc: &mut impl Rpc, inv: &mut Inventory) -> AppResult<()> {
    for (disk, action, ptr) in [
        (false, "DescribeInstances", "/Instances/Instance"),
        (true, "DescribeDisks", "/Disks/Disk"),
    ] {
        if disk && !has(a, "disks") {
            continue;
        }
        let mut seen = HashSet::new();
        let mut cursor = None;
        let mut count = 0;
        loop {
            let mut args = vec![("MaxResults", "50".to_owned())];
            if let Some(t) = cursor.take() {
                args.push(("NextToken", t))
            }
            let v = rpc.call(Operation::Alibaba(action, args)).await?;
            if !v["Code"].is_null() {
                return Err(upstream());
            }
            for item in rows(v.pointer(ptr).ok_or_else(shape)?)? {
                compute_item(inv, item, true, disk)?;
                count += 1;
            }
            let Some(next) = v["NextToken"].as_str().filter(|s| !s.is_empty()) else {
                if v["TotalCount"].as_u64().is_some_and(|n| n != count) {
                    return Err(shape());
                }
                break;
            };
            if next.len() > 4096 || !seen.insert(next.to_owned()) {
                return Err(shape());
            }
            cursor = Some(next.to_owned());
        }
    }
    if has(a, "quota") {
        let v = rpc
            .call(Operation::Alibaba(
                "DescribeAccountAttributes",
                vec![("AttributeName.1", "max-security-groups".to_owned())],
            ))
            .await?;
        let attributes = rows(&v["AccountAttributeItems"]["AccountAttributeItem"])?;
        let attr = attributes
            .iter()
            .find(|x| x["AttributeName"] == "max-security-groups")
            .ok_or_else(shape)?;
        let val = &attr["AttributeValues"]["ValueItem"][0]["Value"];
        inv.summary["security_groups_max"] = json!(
            val.as_u64()
                .or_else(|| val.as_str()?.parse().ok())
                .ok_or_else(shape)?
        );
    }
    Ok(())
}

async fn tx_call(
    rpc: &mut impl Rpc,
    service: &'static str,
    action: &'static str,
    body: Value,
) -> AppResult<Value> {
    let mut v = rpc.call(Operation::Tencent(service, action, body)).await?;
    if !v["Response"].is_object() || !v["Response"]["Error"].is_null() {
        return Err(upstream());
    }
    Ok(v["Response"].take())
}
async fn tencent(a: &Account, rpc: &mut impl Rpc, inv: &mut Inventory) -> AppResult<()> {
    for (disk, service, action, key) in [
        (false, "cvm", "DescribeInstances", "InstanceSet"),
        (true, "cbs", "DescribeDisks", "DiskSet"),
    ] {
        if disk && !has(a, "disks") {
            continue;
        }
        let mut offset = 0;
        let mut total = None;
        loop {
            let data = tx_call(rpc, service, action, json!({"Offset":offset,"Limit":50})).await?;
            let n = data["TotalCount"].as_u64().ok_or_else(shape)?;
            if n > MAX_RESOURCES as u64 || total.replace(n).is_some_and(|prior| prior != n) {
                return Err(shape());
            }
            let batch = rows(&data[key])?;
            for item in batch {
                compute_item(inv, item, false, disk)?
            }
            offset += batch.len() as u64;
            if offset == n {
                break;
            }
            if offset > n || batch.is_empty() {
                return Err(shape());
            }
        }
    }
    if has(a, "balance") {
        let v = tx_call(rpc, "billing", "DescribeAccountBalance", json!({})).await?;
        if !v["RealBalance"].is_number() {
            return Err(shape());
        }
        inv.summary["real_balance_fen"] = v["RealBalance"].clone();
    }
    if has(a, "billing") {
        // Mainland China billing month. Keep the provider's decimal precision.
        let month = (Utc::now() + chrono::Duration::hours(8))
            .format("%Y-%m")
            .to_string();
        let v = tx_call(
            rpc,
            "billing",
            "DescribeBillSummaryByProduct",
            json!({"BeginTime":month,"EndTime":month}),
        )
        .await?;
        let ready = match v["Ready"].as_u64() {
            Some(1) => true,
            Some(0) => false,
            _ => return Err(shape()),
        };
        inv.summary["billing_month"] = json!(month);
        inv.summary["billing_ready"] = json!(ready);
        inv.summary["real_total_cost"] = if ready {
            json!(decimal(&v["SummaryTotal"]["RealTotalCost"]).ok_or_else(shape)?)
        } else {
            Value::Null
        };
    }
    if has(a, "budgets") {
        let mut page = 1;
        loop {
            let v = tx_call(
                rpc,
                "billing",
                "DescribeBudget",
                json!({"PageNo":page,"PageSize":10}),
            )
            .await?;
            let data = &v["Data"];
            if v["Code"] != 0 || data["Current"] != page {
                return Err(shape());
            }
            let pages = data["Pages"].as_u64().ok_or_else(shape)?;
            let records = rows(&data["Records"])?;
            if records.is_empty() && page < pages {
                return Err(shape());
            }
            for rec in records {
                let id = field(&rec["BudgetId"]).ok_or_else(shape)?;
                inv.push("cloud_budget",id,text(&rec["BudgetName"]).unwrap_or(id),field(&rec["BudgetStatus"]).unwrap_or("unknown"),
                    json!({"cycle":field(&rec["CycleType"]),"quota":decimal(&rec["BudgetQuota"]),"progress":decimal(&rec["BudgetProgress"])}))?;
            }
            if page >= pages {
                break;
            }
            page += 1;
        }
    }
    Ok(())
}

fn decimal(value: &Value) -> Option<&str> {
    let s = value.as_str()?;
    let unsigned = s.strip_prefix('-').unwrap_or(s);
    let mut pieces = unsigned.split('.');
    let digits = |v: &str| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit());
    (s.len() <= 40
        && digits(pieces.next()?)
        && pieces.next().is_none_or(digits)
        && pieces.next().is_none())
    .then_some(s)
}
