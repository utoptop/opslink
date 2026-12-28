use super::*;
use providers::{Operation, Rpc, collect};
use std::collections::VecDeque;

struct Mock {
    data: VecDeque<Value>,
    calls: Vec<String>,
}
impl Mock {
    fn new(data: Vec<Value>) -> Self {
        Self {
            data: data.into(),
            calls: vec![],
        }
    }
}
impl Rpc for Mock {
    async fn call(&mut self, op: Operation) -> AppResult<Value> {
        self.calls.push(match op {
            Operation::Cloudflare(path) | Operation::Scp(path) => path,
            Operation::DnsCreate(path, body) => format!("POST {path} {body}"),
            Operation::DnsUpdate(path, body) => format!("PATCH {path} {body}"),
            Operation::DnsDelete(path) => format!("DELETE {path}"),
            Operation::ScpPower(id, on) => format!("PATCH {id} {on}"),
            Operation::Netcup(action, _) => action.to_owned(),
            Operation::Alibaba(action, query) => format!("{action} {query:?}"),
            Operation::Tencent(service, action, data) => format!("{service} {action} {data}"),
        });
        self.data.pop_front().ok_or_else(upstream)
    }
}
fn account(provider: &str, extra: &[&str]) -> Account {
    Account {
        ws: "personal".into(),
        id: "a".into(),
        group_id: "default".into(),
        name: "Fixture".into(),
        provider: provider.into(),
        region: "".into(),
        account_id: "".into(),
        extra: extra.iter().map(|s| s.to_string()).collect(),
        enabled: true,
        version: 1,
        expires: None,
        last_sync: None,
        next_sync: 0,
        status: "unverified".into(),
        last_error: None,
        delegated: true,
        service_id: None,
        interval_secs: 0,
        scheduled_at: None,
        count: 0,
        summary: json!({}),
        shared: false,
        source_ws: None,
        shared_allow_write: None,
        shares: Vec::new(),
    }
}
#[tokio::test]
async fn cloudflare_dns_and_r2_cursor_are_bounded() -> AppResult<()> {
    let mut a = account("cloudflare", &["r2"]);
    a.account_id = "b".repeat(32);
    let zone = json!({"success":true,"result":[{"id":"a".repeat(32),"account":{"id":a.account_id},"name":"example.org"}]});
    let mut rpc = Mock::new(vec![
        zone.clone(),
        json!({"success":true,"result_info":{"page":1,"total_pages":2},"result":[{"id":"1","name":"_verify.example.org","type":"TXT","content":"sensitive"}]}),
        json!({"success":true,"result_info":{"page":2,"total_pages":2},"result":[{"id":"2","name":"example.org","type":"AAAA","content":"2001:db8::1"}]}),
        json!({"success":true,"result":{"buckets":[{"name":"one"}]},"result_info":{"cursor":"ab+/="}}),
        json!({"success":true,"result":{"buckets":[{"name":"two"}]}}),
    ]);
    let data = collect(&a, &mut rpc).await?;
    assert_eq!(data.items.len(), 5);
    assert!(rpc.calls[2].ends_with("page=2") && rpc.calls[4].ends_with("cursor=ab%2B%2F%3D"));
    assert!(
        data.items
            .values()
            .all(|item| !item.details.to_string().contains("sensitive"))
    );
    let mut failed = Mock::new(vec![
        zone,
        json!({"success":false,"errors":[{"message":"sensitive"}]}),
    ]);
    assert!(collect(&a, &mut failed).await.is_err());
    Ok(())
}
#[tokio::test]
async fn netcup_logs_out_on_intermediate_failure() -> AppResult<()> {
    let mut a = account("netcup", &[]);
    a.region = "example.org".into();
    for ok in [true, false] {
        let mut rpc = Mock::new(vec![
            json!({"status":"success","responsedata":{"apisessionid":"temporary"}}),
            json!({"status":if ok{"success"}else{"error"},"responsedata":{"dnsrecords":[{"id":1,"hostname":"@","type":"A","destination":"192.0.2.1"}]}}),
            json!({"status":"success"}),
        ]);
        let result = collect(&a, &mut rpc).await;
        assert_eq!(rpc.calls, ["login", "infoDnsRecords", "logout"]);
        if ok {
            assert_eq!(result?.items["cloud_dns:1"].details["address"], "192.0.2.1")
        } else {
            assert!(result.is_err())
        }
    }
    Ok(())
}
#[tokio::test]
async fn alibaba_token_pagination_and_quota() -> AppResult<()> {
    let a = account("aliyun", &["disks", "quota"]);
    let page = json!({"NextToken":"next","Instances":{"Instance":[{"InstanceId":"i-a","PublicIpAddress":{"IpAddress":["192.0.2.1"]},"VpcAttributes":{"VpcId":"vpc-a"}}]}});
    let mut rpc = Mock::new(vec![
        page.clone(),
        json!({"TotalCount":2,"Instances":{"Instance":[{"InstanceId":"i-b","VpcAttributes":{"VpcId":"vpc-a"}}]}}),
        json!({"Disks":{"Disk":[{"DiskId":"d-a","Size":42}]}}),
        json!({"AccountAttributeItems":{"AccountAttributeItem":[{"AttributeName":"max-security-groups","AttributeValues":{"ValueItem":[{"Value":"32"}]}}]}}),
    ]);
    let inv = collect(&a, &mut rpc).await?;
    assert!(rpc.calls[1].contains("NextToken"));
    assert_eq!(inv.items.len(), 5);
    assert_eq!(inv.summary["security_groups_max"], 32);
    assert!(
        collect(&a, &mut Mock::new(vec![page.clone(), page]))
            .await
            .is_err()
    );
    Ok(())
}
#[tokio::test]
async fn tencent_optional_permissions_and_offsets() -> AppResult<()> {
    let a = account("tencent", &["disks", "balance"]);
    let mut rpc = Mock::new(vec![
        json!({"Response":{"InstanceSet":[{"InstanceId":"i-1","PrivateIpAddresses":["10.0.0.2"]}],"TotalCount":2}}),
        json!({"Response":{"InstanceSet":[{"InstanceId":"i-2"}],"TotalCount":2}}),
        json!({"Response":{"DiskSet":[],"TotalCount":0}}),
        json!({"Response":{"RealBalance":-100}}),
    ]);
    let inv = collect(&a, &mut rpc).await?;
    assert_eq!(inv.summary["real_balance_fen"], -100);
    assert!(rpc.calls[1].contains("\"Offset\":1"));
    assert_eq!(
        inv.items["cloud_instance:i-1"].details["ssh"],
        "pending_authorization"
    );
    assert!(
        collect(
            &a,
            &mut Mock::new(vec![json!({"Response":{"Error":{"Message":"sensitive"}}})])
        )
        .await
        .is_err()
    );
    Ok(())
}
#[test]
fn signature_fixtures_and_no_endpoint_override() -> AppResult<()> {
    let mut secret = Credential::default();
    secret.key = "FixtureKey".into();
    secret.secret = "fixture-secret".into();
    let client = transport::client()?;
    let now = chrono::DateTime::from_timestamp(1700000000, 0).unwrap();
    let ali = Operation::Alibaba(
        "DescribeInstances",
        vec![("MaxResults", "50".into()), ("NextToken", "a b+=*~".into())],
    );
    let tx = Operation::Tencent("cvm", "DescribeInstances", json!({"Limit":50,"Offset":0}));
    // Reference digests computed separately with Python hmac and synthetic inputs.
    for (region, op, sig, host) in [
        (
            "cn-hangzhou",
            ali,
            "39cb0ee2911dece808414336fa7d3530c7047b2cbaf3d20225c1061c3eb6f038",
            "ecs.cn-hangzhou.aliyuncs.com",
        ),
        (
            "ap-guangzhou",
            tx,
            "87dc7834f4322862c8b9c1e27b6f9f400e77bf1c221d46a6702d972282e1c882",
            "cvm.tencentcloudapi.com",
        ),
    ] {
        let req = transport::build(
            &client,
            &secret,
            region,
            &op,
            now,
            "fixture-nonce".to_owned(),
        )?
        .build()
        .unwrap();
        assert_eq!(req.url().host_str(), Some(host));
        assert!(req.headers()["authorization"].is_sensitive());
        assert!(
            req.headers()["authorization"]
                .to_str()
                .unwrap()
                .ends_with(sig)
        );
    }
    let mut new = Create {
        name: "Fixture".into(),
        group_id: "default".into(),
        provider: "aliyun".into(),
        region: "https://example.org".into(),
        account_id: String::new(),
        token_type: String::new(),
        credential: secret,
        expires: None,
        extra: vec![],
    };
    assert!(new.validate().is_err());
    new.region = "cn-hangzhou".into();
    new.validate()?;
    new.credential.token = "sts-credential".to_owned();
    assert!(new.validate().is_err());
    Ok(())
}
#[tokio::test]
async fn credential_ciphertext_bound_to_workspace_group_and_account() -> AppResult<()> {
    let a = account("tencent", &[]);
    let vault = VaultManager::service(Zeroizing::new([7; 32]));
    let cipher = vault.encrypt(a.aad().as_bytes(), "sensitive").await?;
    assert!(!cipher.contains("sensitive"));
    for field in ["ws", "group_id", "id", "provider", "region"] {
        let mut changed = json!(a);
        changed[field] = json!("other");
        let target: Account = serde_json::from_value(changed)?;
        assert!(
            vault
                .decrypt(target.aad().as_bytes(), &cipher)
                .await
                .is_err()
        );
    }
    Ok(())
}
#[tokio::test]
async fn snapshot_transaction_filters_group_and_rechecks_lease_and_revocation() -> AppResult<()> {
    let db = crate::db::Database::open_in_memory()?;
    let a = account("tencent", &[]);
    let inv = |n: usize| {
        Mock::new(vec![
            json!({"Response":{"TotalCount":n,"InstanceSet":(0..n).map(|i|json!({"InstanceId":format!("i-{i}")})).collect::<Vec<_>>()}}),
        ])
    };
    let initial = collect(&a, &mut inv(101)).await?;
    let same = collect(&a, &mut inv(101)).await?;
    let empty = collect(&a, &mut inv(0)).await?;
    let revoked = collect(&a, &mut inv(1)).await?;
    db.with_conn(move|c|{
        c.execute_batch(r#"
        INSERT INTO ws_groups(ws,id,name,project,environment) VALUES('personal','private','Test','p','e');
        INSERT INTO ws_services(ws,id,name,permissions,group_ids) VALUES('personal','s','Test','["cloud.read","cloud.sync"]','["default"]');
        INSERT INTO ws_keys(id,ws,service_id,name,hint,digest,expires,permissions,group_ids,host_ids) VALUES('k','personal','s','Test','hint','fake',unixepoch()+60,'["cloud.read","cloud.sync"]','["default"]','[]');
        INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,encrypted,delegated) VALUES
        ('personal','a','default','A','tencent','','sealed','grant'),('personal','b','private','B','tencent','','sealed','grant');"#)?;
        let actor=Actor{name:"machine:k".into(),session:None,proof:Some("fake".into())};
        assert_eq!(store::list(c,&actor,"personal")?["accounts"].as_array().unwrap().len(),1);
        assert!(store::detail(c,&actor,"personal","b",None).is_err());
        let cloud = |op: &str, args: Value| client::client_cloud(c, "fake", true, op, &args);
        assert_eq!(client::client_cloud_auth(c, "fake")?, ("k".into(), true, false));
        let accounts=cloud("cloud_accounts_list",json!({}))?;
        assert_eq!(accounts["accounts"].as_array().unwrap().len(),1);
        assert_eq!(accounts["accounts"][0]["account_id"],"a");
        assert!(["sealed","grant","secret","key","service_id","delegated","summary"].iter().all(|name| !accounts.to_string().contains(name)));
        assert!(cloud("cloud_accounts_list", json!({"workspace_id":"another"})).is_err());
        assert!(cloud("cloud_resources_list",json!({"account_id":"b"})).is_err());
        c.execute("UPDATE ws_keys SET host_ids='[\"host1\"]'",[])?;
        assert!(client::client_cloud_auth(c, "fake")?.1);
        assert_eq!(cloud("cloud_accounts_list",json!({}))?,accounts);
        assert_eq!(cloud("cloud_accounts_list",json!({"account_id":"b"})).unwrap_err().status_code(), axum::http::StatusCode::FORBIDDEN);
        assert_eq!(cloud("cloud_accounts_list",json!({"account_id":"nonexistent-acct"})).unwrap_err().status_code(), axum::http::StatusCode::NOT_FOUND);
        assert!(require(c,&actor,"personal","cloud.sync",None).is_err());
        c.execute("UPDATE ws_keys SET host_ids='[]'",[])?;
        let status = || cloud("cloud_sync_status",json!({"account_id":"a"}));
        assert!(status()?["accounts"][0]["success"].is_null());
        let begin=||->AppResult<Account>{
            c.execute("UPDATE ws_cloud_accounts SET next_sync=0 WHERE id='a'",[])?;
            let a=store::load(c,"personal","a")?;
            store::begin(c,&actor,&a,"lease")?;Ok(a)
        };
        let first=begin()?;
        assert!(store::begin(c,&actor,&first,"other").is_err());
        store::finish(c,&actor,&first,"lease",Ok(initial),std::time::Instant::now())?;
        let page = cloud("cloud_resources_list",json!({"resource_type":"cloud_instance","provider":"tencent"}))?;
        assert_eq!(page["next_offset"],50);
        assert_eq!(page["items"].as_array().unwrap().len(),50);
        assert!(page["items"][0].get("details").is_none());
        let last=cloud("cloud_resources_list",json!({"offset":100,"limit":5}))?;
        assert_eq!(last["items"].as_array().unwrap().len(),1);
        assert!(last["next_offset"].is_null());
        assert_eq!(cloud("cloud_resources_list",json!({"provider":"netcup"}))?["items"],json!([]));
        let good=status()?;
        assert_eq!(good["accounts"][0]["success"],true);
        assert!(good["accounts"][0]["duration_ms"].is_u64());
        let snapshot=store::detail(c,&actor,"personal","a",None)?;
        assert!(snapshot["account"]["summary"].get("_sync").is_none());
        let cursor=snapshot["next_cursor"].as_str().unwrap().to_owned();
        assert_eq!(store::detail(c,&actor,"personal","a",Some(cursor.clone()))?["items"].as_array().unwrap().len(),1);
        store::finish(c,&actor,&begin()?,"lease",Ok(same),std::time::Instant::now())?;
        assert!(store::detail(c,&actor,"personal","a",Some(cursor)).is_err());
        assert_eq!(c.query_row("SELECT sum(version) FROM ws_resources",[],|r|r.get::<_,i64>(0))?,101);
        assert!(store::finish(c,&actor,&begin()?,"lease",Err(upstream()),std::time::Instant::now()).is_err());
        assert_eq!(status()?["accounts"][0]["success"],false);
        assert!(status()?["accounts"][0]["error"].is_string());
        assert_eq!(store::load(c,"personal","a")?.count,101);
        store::finish(c,&actor,&begin()?,"lease",Ok(empty),std::time::Instant::now())?;
        assert_eq!(cloud("cloud_resources_list",json!({}))?["items"],json!([]));
        assert_eq!(store::load(c,"personal","a")?.count,0);
        let prior=begin()?;
        c.execute("UPDATE ws_keys SET revoked=unixepoch()",[])?;
        assert!(status().is_err());
        assert!(store::finish(c,&actor,&prior,"lease",Ok(revoked),std::time::Instant::now()).is_err());
        assert_eq!(store::load(c,"personal","a")?.count,0);
        Ok(())
    }).await
}

#[tokio::test]
async fn billing_projects_only_numeric_amounts_and_preserves_unknown_values() -> AppResult<()> {
    let account = account("tencent", &["balance", "billing", "budgets", "disks"]);
    let mut rpc = Mock::new(vec![
        json!({"Response":{"InstanceSet":[],"TotalCount":0}}),
        json!({"Response":{"DiskSet":[{"DiskId":"d-1"}],"TotalCount":1}}),
        json!({"Response":{"RealBalance":123.45}}),
        json!({"Response":{"Ready":1,"SummaryTotal":{"RealTotalCost":"103.00050000"}}}),
        json!({"Response":{"Code":0,"Data":{"Current":1,"Pages":1,"Records":[{"BudgetId":"b-1","BudgetName":"Example","BudgetQuota":"300.00","BudgetNote":"sensitive","BudgetProgress":"bad"}]}}}),
    ]);
    let inv = collect(&account, &mut rpc).await?;
    assert_eq!(inv.summary["real_balance_fen"], 123.45);
    assert_eq!(inv.summary["real_total_cost"], "103.00050000");
    assert!(inv.summary["allocated_disk_gib"].is_null());
    let budget = &inv.items["cloud_budget:b-1"];
    assert!(!budget.details.to_string().contains("sensitive"));
    assert_eq!(budget.details["quota"], "300.00");
    assert!(budget.details["progress"].is_null());
    Ok(())
}

#[tokio::test]
async fn scheduled_sync_is_opt_in_scope_checked_and_revoked_with_service() -> AppResult<()> {
    let db = crate::db::Database::open_in_memory()?;
    db.with_conn(|c|{
        c.execute_batch(r#"
        INSERT INTO ws_services(ws,id,name,permissions,group_ids) VALUES
            ('personal','s','Test','["cloud.sync"]','["default"]'),
            ('personal','wrong','No permission','["cloud.read"]','["default"]');
        INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,encrypted,delegated) VALUES
            ('personal','a','default','A','tencent','','sealed','grant');"#)?;
        assert!(scheduler::due(c)?.is_empty());
        c.execute("UPDATE ws_cloud_accounts SET scheduled_at=unixepoch()-1,service_id='wrong',interval_secs=300",[])?;
        assert!(scheduler::due(c)?.is_empty());
        c.execute("UPDATE ws_cloud_accounts SET service_id='s'",[])?;
        let (actor,account,_)=scheduler::due(c)?.pop().unwrap();
        store::begin(c,&actor,&account,"lease")?;
        assert!(scheduler::due(c)?.is_empty());
        c.execute("UPDATE ws_services SET disabled=1 WHERE id='s'",[])?;
        assert!(store::check(c,&actor,&account,"lease").is_err());
        let refreshed=store::load(c,"personal","a")?;
        assert!(!refreshed.delegated && refreshed.scheduled_at.is_none());
        c.execute("UPDATE ws_cloud_accounts SET delegated='sealed',expires=unixepoch()-1",[])?;
        assert!(scheduler::due(c)?.is_empty());
        let expired=store::load(c,"personal","a")?;
        assert!(expired.live().is_err() && !expired.delegated && expired.status=="expired");
        Ok(())
    }).await
}

#[test]
fn cloud_input_rejects_injection_and_unsafe_defaults() {
    let mut dns = json!({"operation":"dns_create","type":"A","name":"a.example.org","content":"192.0.2.1","ttl":1,"proxied":false});
    assert!(writes::valid(&dns));
    for (k, v) in [
        ("url", json!("https://example.org")),
        ("name", json!("a..org")),
        ("type", json!("AAAA")),
        ("ttl", json!(50)),
        ("content", json!("1.1.1.1\n")),
    ] {
        let mut bad = dns.clone();
        bad[k] = v;
        assert!(!writes::valid(&bad));
    }
    dns["proxied"] = json!(true);
    dns["ttl"] = json!(300);
    assert!(!writes::valid(&dns));
    assert!(!writes::valid(&json!({"operation":"instance_stop"})));
    assert!(!writes::valid(
        &json!({"operation":"instance_stop","acknowledge_charges":true,"force":true})
    ));
    assert!(!writes::valid(
        &json!({"operation":"dns_delete","name":"wildcard"})
    ));
}

#[tokio::test]
async fn cloudflare_mutations_require_fresh_state_and_readback() -> AppResult<()> {
    let a = account("cloudflare", &[]);
    let cred = Credential::default();
    let zone = "a".repeat(32);
    let id = "b".repeat(32);
    let zone_page =
        json!({"success":true,"result":[{"id":zone,"name":"example.org","status":"active"}]});
    let empty = json!({"success":true,"result":[]});
    let row =
        json!({"type":"A","name":"a.example.org","content":"192.0.2.1","ttl":1,"proxied":false});
    let timestamp = "2026-12-20T18:00:00Z";
    let page = |row: &Value| {
        let mut v = row.clone();
        v["id"] = json!(id);
        v["modified_on"] = json!(timestamp);
        json!({"success":true,"result":[v]})
    };
    let reply = json!({"success":true,"result":{"id":id}});
    let mut change = json!({"operation":"dns_create","provider":"cloudflare","source":format!("cloud_domain:{zone}"),"before":null,"after":row});
    let mut rpc = Mock::new(vec![
        zone_page.clone(),
        empty.clone(),
        reply.clone(),
        zone_page.clone(),
        page(&row),
    ]);
    writes::apply(&a, &cred, &mut rpc, &change).await?;
    assert!(rpc.calls[2].starts_with(&format!("POST /zones/{zone}/dns_records ")));
    assert_eq!(rpc.calls.len(), 5);
    let mut duplicate = Mock::new(vec![zone_page.clone(), page(&row)]);
    assert!(
        writes::apply(&a, &cred, &mut duplicate, &change)
            .await
            .is_err()
    );
    assert_eq!(duplicate.calls.len(), 2);
    change["source"] = json!(format!("cloud_dns:{zone}:{id}"));
    change["operation"] = json!("dns_update");
    change["before"] = row.clone();
    change["after"]["content"] = json!("192.0.2.2");
    let mut drift = Mock::new(vec![zone_page.clone(), page(&row)]);
    assert!(writes::apply(&a, &cred, &mut drift, &change).await.is_err());
    assert_eq!(drift.calls.len(), 2);
    change["previous_modified"] = json!(timestamp);
    let mut rpc = Mock::new(vec![
        zone_page.clone(),
        page(&row),
        reply.clone(),
        zone_page.clone(),
        page(&change["after"]),
    ]);
    writes::apply(&a, &cred, &mut rpc, &change).await?;
    assert!(rpc.calls[2].starts_with(&format!("PATCH /zones/{zone}/dns_records/{id} ")));
    change["operation"] = json!("dns_delete");
    change["after"] = Value::Null;
    let mut lost = Mock::new(vec![zone_page.clone(), page(&row)]);
    assert!(writes::apply(&a, &cred, &mut lost, &change).await.is_err());
    assert_eq!(lost.calls.len(), 3);
    let mut rpc = Mock::new(vec![zone_page.clone(), page(&row), reply, zone_page, empty]);
    writes::apply(&a, &cred, &mut rpc, &change).await?;
    assert_eq!(
        rpc.calls[2],
        format!("DELETE /zones/{zone}/dns_records/{id}")
    );
    Ok(())
}

#[tokio::test]
async fn power_operations_use_scoped_ids_and_confirm_final_state() -> AppResult<()> {
    let cred = Credential::default();
    let ali = |state: &str| json!({"Instances":{"Instance":[{"InstanceId":"i-a","Status":state}]}});
    let cvm = |state: &str| json!({"Response":{"TotalCount":1,"InstanceSet":[{"InstanceId":"ins-a","InstanceState":state}]}});
    let scp = |state: &str| json!({"id":1,"name":"fixture","serverLiveInfo":{"state":state}});
    let mut change = json!({"operation":"instance_start","provider":"aliyun","source":"cloud_instance:i-a","before":{"state":"Stopped"},"after":{"state":"Running"}});
    let mut rpc = Mock::new(vec![
        ali("Stopped"),
        json!({"RequestId":"ok"}),
        ali("Running"),
    ]);
    writes::apply(&account("aliyun", &[]), &cred, &mut rpc, &change).await?;
    assert!(rpc.calls[1].contains("StartInstance") && rpc.calls[1].contains("i-a"));
    change = json!({"operation":"instance_stop","provider":"tencent","source":"cloud_instance:ins-a","before":{"state":"RUNNING"},"after":{"state":"STOPPED"}});
    let mut rpc = Mock::new(vec![
        cvm("RUNNING"),
        json!({"Response":{"RequestId":"ok"}}),
        cvm("STOPPED"),
    ]);
    writes::apply(&account("tencent", &[]), &cred, &mut rpc, &change).await?;
    assert!(
        rpc.calls[1].contains("StopInstances")
            && rpc.calls[1].contains("SOFT")
            && rpc.calls[1].contains("ins-a")
    );
    change = json!({"operation":"instance_start","provider":"netcup","source":"cloud_instance:1","before":{"state":"SHUTOFF"},"after":{"state":"RUNNING"}});
    let mut a = account("netcup", &[]);
    a.region = "scp".into();
    let list = json!([{"id":1}]);
    let mut rpc = Mock::new(vec![
        list.clone(),
        scp("SHUTOFF"),
        json!({}),
        list,
        scp("RUNNING"),
    ]);
    writes::apply(&a, &cred, &mut rpc, &change).await?;
    assert_eq!(rpc.calls[2], "PATCH 1 true");
    Ok(())
}

#[test]
fn generic_gateway_signing_ssrf_and_classification() -> AppResult<()> {
    let http = transport::client()?;
    let now = chrono::DateTime::from_timestamp(1700000000, 0).unwrap();

    // 1. Cloudflare: REST method classification, Bearer auth, SSRF rejection
    let cf = account("cloudflare", &[]);
    let mut cf_cred = Credential::default();
    cf_cred.token = "cf-secret-token-123456".into();

    let cf_read = client::plan_call(
        &cf,
        &json!({"account_id":"a","method":"GET","path":"/zones?per_page=20","query":{"status":"active"}}),
        "stamp".into(),
    )?;
    assert!(!cf_read.is_write && !cf_read.is_high_risk);
    let cf_req = transport::build_generic_request(&http, &cf_cred, &cf_read.spec_for_test(), now, "n")?;
    assert_eq!(
        cf_req.url().as_str(),
        "https://api.cloudflare.com/client/v4/zones?per_page=20&status=active"
    );
    assert!(cf_req.headers()["authorization"].is_sensitive());

    let cf_head = client::plan_call(&cf, &json!({"account_id":"a","method":"HEAD","path":"/zones"}), "s".into())?;
    assert!(!cf_head.is_write && !cf_head.is_high_risk);

    let cf_post = client::plan_call(
        &cf,
        &json!({"account_id":"a","method":"POST","path":"/zones/z1/dns_records","body":{"type":"A","name":"a.example.org","content":"1.2.3.4"}}),
        "s".into(),
    )?;
    assert!(cf_post.is_write && !cf_post.is_high_risk);

    let cf_del = client::plan_call(
        &cf,
        &json!({"account_id":"a","method":"DELETE","path":"/zones/z1/dns_records/r1"}),
        "s".into(),
    )?;
    assert!(cf_del.is_write && cf_del.is_high_risk);

    for evil in [
        json!({"account_id":"a","path":"https://evil.example/zones"}),
        json!({"account_id":"a","path":"//evil.example/zones"}),
        json!({"account_id":"a","path":"/zones/../../etc/passwd"}),
        json!({"account_id":"a","path":"/zones/%2e%2e/secret"}),
        json!({"account_id":"a","path":"/zones@evil.example"}),
        json!({"account_id":"a","path":"/zones","service":"evil.example"}),
        json!({"account_id":"a","method":"GET","path":"/zones","body":{"x":1}}),
    ] {
        assert!(client::plan_call(&cf, &evil, "s".into()).is_err(), "must reject {evil}");
    }

    // 2. Aliyun: ACS3-HMAC-SHA256 reference vector, read/write/high-risk, *.aliyuncs.com whitelist
    let mut ali = account("aliyun", &[]);
    ali.region = "cn-hangzhou".into();
    let mut ak = Credential::default();
    ak.key = "FixtureKey".into();
    ak.secret = "fixture-secret".into();
    let ali_read = client::plan_call(
        &ali,
        &json!({"account_id":"a","service":"ecs","action":"DescribeInstances","query":{"MaxResults":50,"NextToken":"a b+=*~"}}),
        "s".into(),
    )?;
    assert!(!ali_read.is_write && !ali_read.is_high_risk);
    let ali_req = transport::build_generic_request(&http, &ak, &ali_read.spec_for_test(), now, "fixture-nonce")?;
    assert_eq!(ali_req.url().host_str(), Some("ecs.cn-hangzhou.aliyuncs.com"));
    assert!(
        ali_req.headers()["authorization"]
            .to_str()
            .unwrap()
            .ends_with("39cb0ee2911dece808414336fa7d3530c7047b2cbaf3d20225c1061c3eb6f038")
    );
    let ali_dns = client::plan_call(&ali, &json!({"account_id":"a","service":"alidns","action":"ListDomainRecords"}), "s".into())?;
    assert!(!ali_dns.is_write);
    let ali_dns_req = transport::build_generic_request(&http, &ak, &ali_dns.spec_for_test(), now, "n")?;
    assert_eq!(ali_dns_req.url().host_str(), Some("alidns.aliyuncs.com"));
    assert_eq!(ali_dns_req.headers()["x-acs-version"], "2015-01-09");

    for read_act in ["DescribeVpcs", "ListBuckets", "GetInstance", "QueryAccountBalance", "CheckDomain"] {
        let p = client::plan_call(&ali, &json!({"account_id":"a","service":"ecs","action":read_act}), "s".into())?;
        assert!(!p.is_write && !p.is_high_risk, "{read_act}");
    }
    let ali_write = client::plan_call(&ali, &json!({"account_id":"a","service":"alidns","action":"AddDomainRecord"}), "s".into())?;
    assert!(ali_write.is_write && !ali_write.is_high_risk);
    for del_act in ["DeleteDomainRecord", "TerminateInstance", "ReleaseEipAddress"] {
        let p = client::plan_call(&ali, &json!({"account_id":"a","service":"ecs","action":del_act}), "s".into())?;
        assert!(p.is_write && p.is_high_risk, "{del_act}");
    }
    for evil in [
        json!({"account_id":"a","service":"evil.com","action":"DescribeInstances"}),
        json!({"account_id":"a","service":"ecs.aliyuncs.com.evil.com","action":"DescribeInstances"}),
        json!({"account_id":"a","service":"ecs","region":"cn-hangzhou.evil.com","action":"DescribeInstances"}),
    ] {
        assert!(client::plan_call(&ali, &evil, "s".into()).is_err(), "must reject {evil}");
    }

    // 3. Tencent: TC3-HMAC-SHA256 reference vector, read/write/high-risk, *.tencentcloudapi.com whitelist
    let mut tx = account("tencent", &[]);
    tx.region = "ap-guangzhou".into();
    let tx_read = client::plan_call(
        &tx,
        &json!({"account_id":"a","service":"cvm","action":"DescribeInstances","body":{"Limit":50,"Offset":0}}),
        "s".into(),
    )?;
    assert!(!tx_read.is_write && !tx_read.is_high_risk);
    let tx_req = transport::build_generic_request(&http, &ak, &tx_read.spec_for_test(), now, "n")?;
    assert_eq!(tx_req.url().host_str(), Some("cvm.tencentcloudapi.com"));
    assert!(
        tx_req.headers()["authorization"]
            .to_str()
            .unwrap()
            .ends_with("87dc7834f4322862c8b9c1e27b6f9f400e77bf1c221d46a6702d972282e1c882")
    );
    let tx_del = client::plan_call(&tx, &json!({"account_id":"a","service":"dnspod","action":"DeleteRecord","body":{"Domain":"example.org","RecordId":1}}), "s".into())?;
    assert!(tx_del.is_write && tx_del.is_high_risk);
    assert!(client::plan_call(&tx, &json!({"account_id":"a","service":"cvm.tencentcloudapi.com.evil.com","action":"DescribeInstances"}), "s".into()).is_err());

    // 4. Netcup CCP & SCP
    let mut nc = account("netcup", &[]);
    nc.region = "example.org".into();
    let nc_read = client::plan_call(&nc, &json!({"account_id":"a","action":"infoDnsRecords","body":{"apikey":"spoof"}}), "s".into())?;
    assert!(!nc_read.is_write && !nc_read.is_high_risk);
    let nc_write = client::plan_call(&nc, &json!({"account_id":"a","action":"updateDnsRecords","body":{}}), "s".into())?;
    assert!(nc_write.is_write && !nc_write.is_high_risk);
    let nc_del = client::plan_call(&nc, &json!({"account_id":"a","action":"deleteDomain","body":{}}), "s".into())?;
    assert!(nc_del.is_write && nc_del.is_high_risk);
    assert!(client::plan_call(&nc, &json!({"account_id":"a","action":"login"}), "s".into()).is_err());
    assert!(client::plan_call(&nc, &json!({"account_id":"a","action":"logout"}), "s".into()).is_err());

    let mut scp = account("netcup", &[]);
    scp.region = "scp".into();
    let scp_read = client::plan_call(&scp, &json!({"account_id":"a","method":"GET","path":"/servers"}), "s".into())?;
    assert!(!scp_read.is_write && !scp_read.is_high_risk);
    let scp_req = transport::build_generic_request(&http, &cf_cred, &scp_read.spec_for_test(), now, "n")?;
    assert_eq!(scp_req.url().as_str(), "https://www.servercontrolpanel.de/scp-core/api/v1/servers");
    let scp_del = client::plan_call(&scp, &json!({"account_id":"a","method":"DELETE","path":"/servers/1"}), "s".into())?;
    assert!(scp_del.is_write && scp_del.is_high_risk);
    Ok(())
}

#[test]
fn bounded_response_truncates_over_32kib_and_scrubs_secrets() {
    let mut cred = Credential::default();
    cred.token = "super-secret-cf-token-9999".into();

    // Small JSON response: preserved as JSON, secrets scrubbed, NextToken kept
    let small = json!({"success":true,"NextToken":"page-2","echo":"super-secret-cf-token-9999","password":"plain-secret"}).to_string();
    let res = transport::format_bounded_response(200, small.as_bytes(), small.len(), &cred, &["session-abc-12345"]);
    assert!(!res.truncated);
    assert_eq!(res.original_bytes, small.len());
    assert_eq!(res.body["NextToken"], "page-2");
    assert_eq!(res.body["password"], "[REDACTED]");
    assert!(!res.body.to_string().contains("super-secret-cf-token-9999"));

    // Oversized (> 32 KiB) multi-byte UTF-8 response: truncated cleanly with original_bytes
    let big = format!(
        "{{\"data\":\"{}\",\"leak\":\"{}\"}}",
        "中".repeat(12000),
        cred.token
    );
    assert!(big.len() > transport::MAX_GATEWAY_RESPONSE_BYTES);
    let over = transport::format_bounded_response(200, big.as_bytes(), big.len(), &cred, &[]);
    assert!(over.truncated);
    assert_eq!(over.original_bytes, big.len());
    assert!(over.returned_bytes.unwrap() <= transport::MAX_GATEWAY_RESPONSE_BYTES);
    assert!(over.truncation_notice.unwrap().contains(&big.len().to_string()));
    assert!(!over.body.to_string().contains(&cred.token));
}

#[tokio::test]
async fn legacy_cloudflare_project_keys_migrate_smoothly_to_personal_workspace() -> AppResult<()> {
    let db = crate::db::Database::open_in_memory()?;
    let st = AppState::new(crate::config::Config::from_env(), db.clone());
    st.vault
        .setup(&db, Zeroizing::new("test-passphrase-305".into()))
        .await?;

    let legacy_id = "cf-legacy-1";
    let token = "cf_legacy_secret_token_9876543210";
    let cipher = st
        .vault
        .encrypt(format!("project-key:cloudflare:{legacy_id}").as_bytes(), token)
        .await?;
    db.with_conn(move |c| {
        c.execute(
            "INSERT INTO users(username,role,password) VALUES('owner','admin','hash')",
            [],
        )?;
        c.execute(
            "INSERT INTO project_keys(id,kind,label,ciphertext,verified) VALUES(?,'cloudflare','Legacy CF',?,unixepoch())",
            params![legacy_id, cipher],
        )?;
        Ok(())
    })
    .await?;

    let count = migrate_legacy_cloudflare_keys(&st, "owner").await?;
    assert_eq!(count, 1);
    // Idempotent second call
    assert_eq!(migrate_legacy_cloudflare_keys(&st, "owner").await?, 0);

    let (remaining, migrated_acc, encrypted): (i64, Account, String) = db
        .with_conn(|c| {
            let rem: i64 = c.query_row(
                "SELECT count(*) FROM project_keys WHERE kind='cloudflare'",
                [],
                |r| r.get(0),
            )?;
            let id: String = c.query_row(
                "SELECT id FROM ws_cloud_accounts WHERE ws='personal' AND provider='cloudflare'",
                [],
                |r| r.get(0),
            )?;
            let acc = store::load(c, "personal", &id)?;
            let enc: String = c.query_row(
                "SELECT encrypted FROM ws_cloud_accounts WHERE ws='personal' AND id=?",
                [&id],
                |r| r.get(0),
            )?;
            Ok((rem, acc, enc))
        })
        .await?;
    assert_eq!(remaining, 0);
    assert_eq!(migrated_acc.name, "Legacy CF");
    assert_eq!(migrated_acc.provider, "cloudflare");
    assert_eq!(migrated_acc.region, "");
    assert_eq!(migrated_acc.account_id, "");
    let decrypted = st.vault.decrypt(migrated_acc.aad().as_bytes(), &encrypted).await?;
    let cred: Credential = serde_json::from_str(&decrypted)?;
    assert_eq!(cred.token, token);

    // Verify Cloudflare AAD compatibility when account_id is populated (v23 region -> v24 account_id)
    let mut cf_v24 = account("cloudflare", &["r2"]);
    cf_v24.account_id = "c".repeat(32);
    cf_v24.region = String::new();
    let legacy_aad = json!([
        "opslink-cloud-v1",
        cf_v24.ws,
        cf_v24.id,
        cf_v24.group_id,
        "cloudflare",
        "c".repeat(32),
        ["r2"],
        Option::<i64>::None
    ])
    .to_string();
    assert_eq!(cf_v24.aad(), legacy_aad);
    Ok(())
}

#[tokio::test]
async fn cloudflare_dual_token_verify_and_sync_error_detail() -> AppResult<()> {
    struct MockVerify {
        calls: Vec<String>,
        responses: VecDeque<(u16, Value)>,
    }
    impl transport::CfVerifyRpc for MockVerify {
        async fn get_verify(&mut self, path: &str, _token: &str) -> AppResult<(u16, Value)> {
            self.calls.push(path.to_owned());
            Ok(self.responses.pop_front().unwrap_or((500, json!({}))))
        }
    }

    let aid = "1".repeat(32);

    // 1. User token succeeds on /user/tokens/verify
    let mut m1 = MockVerify {
        calls: vec![],
        responses: vec![(200, json!({"success":true,"result":{"status":"active"}}))].into(),
    };
    let r1 = transport::verify_cloudflare_token("usr_valid_token_12345", "", &mut m1).await?;
    assert_eq!(r1.token_type, "user");
    assert_eq!(m1.calls, ["/user/tokens/verify"]);

    // 2. Account-owned token (cfat_...) with account_id hits /accounts/{id}/tokens/verify first
    let mut m2 = MockVerify {
        calls: vec![],
        responses: vec![(200, json!({"success":true,"result":{"status":"active"}}))].into(),
    };
    let r2 = transport::verify_cloudflare_token("cfat_account_token_12345", &aid, &mut m2).await?;
    assert_eq!(r2.token_type, "account");
    assert_eq!(m2.calls, [format!("/accounts/{aid}/tokens/verify")]);

    // 3. Non-prefixed account token with account_id falls back from /user/tokens/verify -> /accounts/{id}/tokens/verify
    let mut m3 = MockVerify {
        calls: vec![],
        responses: vec![
            (401, json!({"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}]})),
            (200, json!({"success":true,"result":{"status":"active"}})),
        ]
        .into(),
    };
    let r3 = transport::verify_cloudflare_token("acct_token_no_prefix", &aid, &mut m3).await?;
    assert_eq!(r3.token_type, "account");
    assert_eq!(
        m3.calls,
        ["/user/tokens/verify".to_owned(), format!("/accounts/{aid}/tokens/verify")]
    );

    // 4. cfat_ account token missing account_id returns actionable hint
    let mut m4 = MockVerify {
        calls: vec![],
        responses: vec![(401, json!({"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}]}))].into(),
    };
    let err = transport::verify_cloudflare_token("cfat_missing_aid_12345", "", &mut m4)
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("Account ID"));

    // 5. Sync failure on Cloudflare DNS records captures concrete permission hint & persists to last_error
    let mut a = account("cloudflare", &[]);
    a.account_id = aid.clone();
    let zone = json!({"success":true,"result":[{"id":"a".repeat(32),"account":{"id":aid},"name":"example.org"}]});
    let mut failed_rpc = Mock::new(vec![
        zone,
        json!({"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}),
    ]);
    let sync_err = collect(&a, &mut failed_rpc).await.err().unwrap();
    let msg = sync_err.to_string();
    assert!(msg.contains("10000") && msg.contains("Zone:DNS:Read"), "{msg}");

    let db = crate::db::Database::open_in_memory()?;
    db.with_conn(|c| {
        c.execute(
            "INSERT INTO users(username,role,password) VALUES('owner','admin','hash')",
            [],
        )?;
        c.execute(
            "INSERT INTO sessions(token_hash,created_at,expires_at,last_seen_at) VALUES('sess','2026-01-01T00:00:00Z','2099-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            [],
        )?;
        c.execute(
            "INSERT INTO identities(token,username) VALUES('sess','owner')",
            [],
        )?;
        c.execute(
            "INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,account_id,encrypted,lease,lease_until) \
             VALUES('personal','cf-err','default','CF','cloudflare','','','enc','lease-1',unixepoch()+90)",
            [],
        )?;
        let acc = store::load(c, "personal", "cf-err")?;
        let actor = Actor {
            name: "owner".into(),
            session: Some(crate::security::auth::AuthSession {
                token_hash: "sess".into(),
                identity: crate::security::identity::Identity {
                    username: "owner".into(),
                    role: "admin".into(),
                    grant: None,
                },
            }),
            proof: None,
        };
        let _ = store::finish(c, &actor, &acc, "lease-1", Err(sync_err), std::time::Instant::now());
        let listed = store::list(c, &actor, "personal")?;
        let err_str = listed["accounts"][0]["last_error"].as_str().unwrap_or("");
        assert!(err_str.contains("Zone:DNS:Read"), "last_error={err_str}");
        Ok(())
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn cloud_migration_repeat_no_merge_and_reversible_rollback() -> AppResult<()> {
    let dir = tempfile::tempdir().unwrap();
    let cfg = crate::config::Config {
        bind_addr: "127.0.0.1:0".into(),
        data_dir: dir.path().to_path_buf(),
        vault_idle_timeout_secs: 600,
        session_ttl_secs: 3600,
        secure_cookie: false,
        monitor_bg_interval_secs: 60,
        monitor_ws_interval_secs: 5,
        monitor_retention_hours: 1,
    };
    let db = crate::db::Database::open_in_memory()?;
    let st = AppState::new(cfg, db);
    st.vault
        .setup(&st.db, Zeroizing::new("test-master-pass-306".into()))
        .await?;
    let tok_a = "cf_token_alpha_distinct_111111111111";
    let tok_b = "cf_token_beta_distinct_222222222222";
    let enc_a = st.vault.encrypt(b"project-key:cloudflare:cf-leg-a", tok_a).await?;
    let enc_b = st.vault.encrypt(b"project-key:cloudflare:cf-leg-b", tok_b).await?;
    st.db
        .with_conn(move |c| {
            c.execute(
                "INSERT INTO project_keys(id,kind,label,ciphertext,verified) VALUES('cf-leg-a','cloudflare','CF ReadOnly',?,1700000001)",
                [enc_a],
            )?;
            c.execute(
                "INSERT INTO project_keys(id,kind,label,ciphertext,verified) VALUES('cf-leg-b','cloudflare','CF AdminWrite',?,1700000002)",
                [enc_b],
            )?;
            Ok(())
        })
        .await?;

    // 1. First migration moves both tokens separately without merging.
    assert_eq!(migrate_legacy_cloudflare_keys(&st, "owner").await?, 2);
    // 2. Repeated migration is strictly idempotent.
    assert_eq!(migrate_legacy_cloudflare_keys(&st, "owner").await?, 0);

    let (pk_left, ws_count) = st
        .db
        .with_conn(|c| {
            let pk: i64 = c.query_row(
                "SELECT COUNT(*) FROM project_keys WHERE kind='cloudflare'",
                [],
                |r| r.get(0),
            )?;
            let ws: i64 = c.query_row(
                "SELECT COUNT(*) FROM ws_cloud_accounts WHERE ws='personal' AND provider='cloudflare'",
                [],
                |r| r.get(0),
            )?;
            Ok((pk, ws))
        })
        .await?;
    assert_eq!(pk_left, 0);
    assert_eq!(ws_count, 2);

    // 3. Rollback restores both original project_keys rows and removes migrated ws_cloud_accounts.
    assert_eq!(rollback_legacy_cloudflare_migration(&st, "owner", None).await?, 2);
    // Repeated rollback is idempotent.
    assert_eq!(rollback_legacy_cloudflare_migration(&st, "owner", None).await?, 0);

    let (pk_restored, ws_after_rb) = st
        .db
        .with_conn(|c| {
            let pk: i64 = c.query_row(
                "SELECT COUNT(*) FROM project_keys WHERE kind='cloudflare'",
                [],
                |r| r.get(0),
            )?;
            let ws: i64 = c.query_row(
                "SELECT COUNT(*) FROM ws_cloud_accounts WHERE ws='personal' AND provider='cloudflare'",
                [],
                |r| r.get(0),
            )?;
            Ok((pk, ws))
        })
        .await?;
    assert_eq!(pk_restored, 2);
    assert_eq!(ws_after_rb, 0);

    // 4. Re-migrating after rollback works cleanly again.
    assert_eq!(migrate_legacy_cloudflare_keys(&st, "owner").await?, 2);
    Ok(())
}

#[tokio::test]
async fn cloudflare_three_id_separation_and_two_part_verify() -> AppResult<()> {
    struct MockDetailed {
        calls: Vec<String>,
        responses: VecDeque<(u16, Value)>,
    }
    impl transport::CfVerifyRpc for MockDetailed {
        async fn get_verify(&mut self, path: &str, _token: &str) -> AppResult<(u16, Value)> {
            self.calls.push(path.to_owned());
            Ok(self.responses.pop_front().unwrap_or((500, json!({}))))
        }
    }

    let valid_aid = "a".repeat(32);
    let token_id = "b".repeat(32);

    // 1. Reject pasting verify-returned Token ID into Cloudflare Account ID field.
    let mut m_same = MockDetailed {
        calls: vec![],
        responses: vec![(
            200,
            json!({"success": true, "result": {"id": token_id, "status": "active"}}),
        )]
        .into(),
    };
    let err = transport::verify_cloudflare_token_typed("usr_token_12345678", &token_id, "user", &mut m_same)
        .await
        .err()
        .unwrap();
    assert!(
        err.to_string().contains("Token ID") && err.to_string().contains("Account ID"),
        "unexpected err: {err}"
    );

    // 2. Explicit account token_type requires 32-hex Account ID.
    let mut m_missing = MockDetailed {
        calls: vec![],
        responses: VecDeque::new(),
    };
    let err_missing = transport::verify_cloudflare_token_typed("cfat_token_12345678", "", "account", &mut m_missing)
        .await
        .err()
        .unwrap();
    assert!(err_missing.to_string().contains("Account ID"));
    assert!(m_missing.calls.is_empty());

    // 3. Two-part verify distinguishes valid token from missing DNS permission.
    let mut m_split = MockDetailed {
        calls: vec![],
        responses: vec![
            (
                200,
                json!({"success": true, "result": {"id": token_id, "status": "active"}}),
            ),
            (
                200,
                json!({"success": true, "result": [{"id": "c".repeat(32), "name": "example.org"}]}),
            ),
            (
                403,
                json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}]}),
            ),
        ]
        .into(),
    };
    let detailed = transport::verify_cloudflare_detailed(
        "cfat_account_token_valid_12345",
        &valid_aid,
        "account",
        false,
        &mut m_split,
    )
    .await?;
    assert!(detailed.ok);
    assert_eq!(detailed.token["valid"], true);
    assert_eq!(detailed.token["token_type"], "account");
    assert_eq!(detailed.token["token_id"].as_str(), Some(token_id.as_str()));
    assert_eq!(
        detailed.token["endpoint"],
        format!("/accounts/{valid_aid}/tokens/verify")
    );
    assert_eq!(detailed.permissions["zones"]["readable"], true);
    assert_eq!(detailed.permissions["dns"]["readable"], false);
    assert!(
        detailed.permissions["dns"]["detail"]
            .as_str()
            .unwrap_or("")
            .contains("Zone:DNS:Read")
    );
    assert!(!detailed.sync_ready);
    assert!(detailed.summary.contains("Token 有效") && detailed.summary.contains("权限不足"));
    Ok(())
}

#[tokio::test]
async fn cross_workspace_reference_sharing_and_isolation() -> AppResult<()> {
    let db = crate::db::Database::open_in_memory()?;
    let proof_team = crate::security::auth::hash_session_token("ows_team_share_test_key_00000000000000000000000");
    let proof_copy = proof_team.clone();
    db.with_conn(move |c| {
        c.execute(
            "INSERT INTO users(username,role,password) VALUES('owner','admin','hash')",
            [],
        )?;
        c.execute(
            "INSERT INTO sessions(token_hash,created_at,expires_at,last_seen_at) VALUES('sess','2026-01-01T00:00:00Z','2099-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            [],
        )?;
        c.execute(
            "INSERT INTO identities(token,username) VALUES('sess','owner')",
            [],
        )?;
        c.execute(
            "INSERT INTO ws_spaces(id,name,kind,organization) VALUES('team-x','Team X','team','Org')",
            [],
        )?;
        c.execute(
            "INSERT INTO ws_groups(ws,id,name,environment,project) VALUES('team-x','grp-x','Default','prod','core')",
            [],
        )?;
        c.execute(
            "INSERT INTO ws_members(ws,username,role,group_ids,disabled) VALUES('team-x','owner','owner','[]',0)",
            [],
        )?;
        c.execute(
            "INSERT INTO ws_services(ws,id,name,permissions,group_ids,disabled) VALUES('team-x','svc-x','Bot','[\"cloud.read\",\"cloud.write\"]','[\"grp-x\"]',0)",
            [],
        )?;
        c.execute(
            "INSERT INTO ws_keys(ws,id,service_id,name,digest,hint,permissions,group_ids,host_ids,expires,disabled) \
             VALUES('team-x','key-x','svc-x','BotKey',?,'ows_team','[\"cloud.read\",\"cloud.write\"]','[\"grp-x\"]','[]',unixepoch()+3600,0)",
            [&proof_copy],
        )?;
        c.execute(
            "INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,account_id,encrypted,delegated) \
             VALUES('personal','cf-owned-1','default','Primary CF','cloudflare','','','enc-1','del-1')",
            [],
        )?;

        // 1. Before sharing: team-x cannot access personal's cloud account -> 403 WORKSPACE_SCOPE.
        let unshared_err = client::prepare_cloud_call(
            c,
            &proof_copy,
            true,
            &json!({"account_id": "cf-owned-1", "method": "GET", "path": "/zones"}),
        )
        .err()
        .unwrap();
        assert_eq!(unshared_err.status_code(), axum::http::StatusCode::FORBIDDEN);
        assert_eq!(unshared_err.code(), "WORKSPACE_SCOPE");

        // 2. Explicitly share by reference (read-only) -> zero duplicate rows in ws_cloud_accounts.
        let owner_actor = Actor {
            name: "owner".into(),
            session: Some(crate::security::auth::AuthSession {
                token_hash: "sess".into(),
                identity: crate::security::identity::Identity {
                    username: "owner".into(),
                    role: "admin".into(),
                    grant: None,
                },
            }),
            proof: None,
        };
        let acc = store::load(c, "personal", "cf-owned-1")?;
        store::modify(
            c,
            &owner_actor,
            &acc,
            Change {
                action: "share".into(),
                version: acc.version,
                name: None,
                account_id: None,
                credential: None,
                service_id: None,
                interval_secs: None,
                expires: None,
                target_ws: Some("team-x".into()),
                target_group_id: Some("grp-x".into()),
                allow_write: Some(false),
            },
            None,
        )?;
        let total_rows: i64 = c.query_row(
            "SELECT COUNT(*) FROM ws_cloud_accounts WHERE id='cf-owned-1'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(total_rows, 1, "credentials must not be duplicated");

        // team-x lists shared account as read-only
        let listed = client::client_cloud_accounts(c, &proof_copy, true, true, &json!({}))?;
        let row = &listed["accounts"][0];
        assert_eq!(row["account_id"], "cf-owned-1");
        assert_eq!(row["shared"], true);
        assert_eq!(row["source_ws"], "personal");
        assert_eq!(row["allowed_levels"], json!(["read"]));

        // team-x read succeeds, write is blocked with 403 CLIENT_SCOPE
        let read_plan = client::prepare_cloud_call(
            c,
            &proof_copy,
            true,
            &json!({"account_id": "cf-owned-1", "method": "GET", "path": "/zones"}),
        )?;
        assert!(!read_plan.is_write);
        assert!(acc.delegated, "the owner keeps its own service delegation");
        assert!(!read_plan.delegated, "a share cannot delegate the owner's inventory service");
        assert_eq!(read_plan.workspace_id, "team-x");
        let write_err = client::prepare_cloud_call(
            c,
            &proof_copy,
            true,
            &json!({"account_id": "cf-owned-1", "method": "POST", "path": "/zones/abc/dns_records", "body": {"type": "A"}}),
        )
        .err()
        .unwrap();
        assert_eq!(write_err.status_code(), axum::http::StatusCode::FORBIDDEN);
        assert_eq!(write_err.code(), "CLIENT_SCOPE");

        // 3. Unshare immediately revokes team-x access.
        let acc2 = store::load(c, "personal", "cf-owned-1")?;
        store::modify(
            c,
            &owner_actor,
            &acc2,
            Change {
                action: "unshare".into(),
                version: acc2.version,
                name: None,
                account_id: None,
                credential: None,
                service_id: None,
                interval_secs: None,
                expires: None,
                target_ws: Some("team-x".into()),
                target_group_id: None,
                allow_write: None,
            },
            None,
        )?;
        let revoked_err = client::prepare_cloud_call(
            c,
            &proof_copy,
            true,
            &json!({"account_id": "cf-owned-1", "method": "GET", "path": "/zones"}),
        )
        .err()
        .unwrap();
        assert_eq!(revoked_err.status_code(), axum::http::StatusCode::FORBIDDEN);
        assert_eq!(revoked_err.code(), "WORKSPACE_SCOPE");
        Ok(())
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn upstream_403_and_500_map_to_real_http_status_with_unified_error_body() -> AppResult<()> {
    use axum::response::IntoResponse;
    use http_body_util::BodyExt;

    let a = account("cloudflare", &[]);
    let plan = client::plan_call(
        &a,
        &json!({"account_id": "a", "method": "POST", "path": "/zones/z1/dns_records", "request_id": "req-403-test"}),
        "stamp-1".into(),
    )?;

    // Upstream 403 -> outer REST HTTP 403 with unified structured fields
    let err_403 = client::map_cloud_http_result(
        &plan,
        Some("req-403-test"),
        transport::BoundedResponse {
            http_status: 403,
            body: json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}]}),
            truncated: false,
            original_bytes: 72,
            returned_bytes: None,
            truncation_notice: None,
        },
    )
    .err()
    .unwrap();
    assert_eq!(err_403.status_code(), axum::http::StatusCode::FORBIDDEN);
    assert_eq!(err_403.code(), "UPSTREAM_FORBIDDEN");
    let resp = err_403.into_response();
    assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let payload: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(payload["http_status"], 403);
    assert_eq!(payload["error_code"], "UPSTREAM_FORBIDDEN");
    assert_eq!(payload["execution_status"], "failed");
    assert_eq!(payload["upstream_status"], 403);
    assert!(
        payload["upstream_error"]
            .as_str()
            .unwrap_or("")
            .contains("10000")
    );
    assert_eq!(payload["request_id"], "req-403-test");

    // Upstream 500 -> outer REST HTTP 502 with upstream_status 500
    let err_500 = client::map_cloud_http_result(
        &plan,
        Some("req-500-test"),
        transport::BoundedResponse {
            http_status: 500,
            body: json!({"message": "Internal provider error"}),
            truncated: false,
            original_bytes: 36,
            returned_bytes: None,
            truncation_notice: None,
        },
    )
    .err()
    .unwrap();
    assert_eq!(err_500.status_code(), axum::http::StatusCode::BAD_GATEWAY);
    assert_eq!(err_500.code(), "UPSTREAM_SERVER_ERROR");
    let resp5 = err_500.into_response();
    assert_eq!(resp5.status(), axum::http::StatusCode::BAD_GATEWAY);
    let body5: Value = serde_json::from_slice(&resp5.into_body().collect().await.unwrap().to_bytes())?;
    assert_eq!(body5["http_status"], 502);
    assert_eq!(body5["upstream_status"], 500);
    assert_eq!(body5["execution_status"], "failed");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn independent_cloud_execution_survives_vault_lock_and_service_restart() -> AppResult<()> {
    use std::os::unix::fs::PermissionsExt;

    let root_dir = tempfile::tempdir().unwrap();
    let data_dir = root_dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let key_file = root_dir.path().join("unattended.key");
    let raw_key: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
    std::fs::write(&key_file, raw_key).unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let _guard = crate::security::unattended::lock_test_key_file(key_file).await;

    let make_cfg = || crate::config::Config {
        bind_addr: "127.0.0.1:0".into(),
        data_dir: data_dir.clone(),
        vault_idle_timeout_secs: 600,
        session_ttl_secs: 3600,
        secure_cookie: false,
        monitor_bg_interval_secs: 60,
        monitor_ws_interval_secs: 5,
        monitor_retention_hours: 1,
    };

    // Phase 1: Admin unlocks web vault, stores a delegated cloud account + an undelegated cloud account + API key.
    let db_path = data_dir.join("aegis.db");
    let delegated_token = "cfat_independent_restart_token_9876543210";
    let aid = "d".repeat(32);
    {
        let db1 = crate::db::Database::open(&db_path)?;
        let st1 = AppState::new(make_cfg(), db1);
        st1.vault
            .setup(&st1.db, Zeroizing::new("master-password-306".into()))
            .await?;

        let mut acc_del = account("cloudflare", &[]);
        acc_del.id = "cf-del-1".into();
        acc_del.account_id = aid.clone();
        acc_del.delegated = true;
        let mut cred = Credential::default();
        cred.token = delegated_token.into();
        let plain_json = Zeroizing::new(serde_json::to_string(&cred)?);
        let web_enc = st1.vault.encrypt(acc_del.aad().as_bytes(), &plain_json).await?;
        let svc_enc = acc_del
            .service(&st1)
            .await?
            .encrypt(acc_del.aad().as_bytes(), &plain_json)
            .await?;

        let mut acc_locked = account("cloudflare", &[]);
        acc_locked.id = "cf-webonly-1".into();
        acc_locked.delegated = false;
        let web_only_enc = st1
            .vault
            .encrypt(acc_locked.aad().as_bytes(), &plain_json)
            .await?;

        st1.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO users(username,role,password) VALUES('owner','admin','hash')",
                    [],
                )?;
                c.execute(
                    "INSERT INTO client_keys(id,owner,name,digest,hint,scopes,direct,expires) \
                     VALUES('k-unattended','owner','Bot','dig-u','olk_u','[\"cloud.read\",\"cloud.write\"]',1,unixepoch()+3600)",
                    [],
                )?;
                c.execute(
                    "INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,account_id,encrypted,delegated) \
                     VALUES('personal','cf-del-1','default','Delegated CF','cloudflare','',?,?,?)",
                    params![aid, web_enc, svc_enc],
                )?;
                c.execute(
                    "INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,account_id,encrypted,delegated) \
                     VALUES('personal','cf-webonly-1','default','WebOnly CF','cloudflare','','',?,NULL)",
                    [web_only_enc],
                )?;
                Ok(())
            })
            .await?;
        st1.vault.lock().await;
    }

    // Phase 2: Simulated container restart — brand-new Database handle + brand-new LOCKED VaultManager + zero web sessions.
    let db2 = crate::db::Database::open(&db_path)?;
    let st2 = AppState::new(make_cfg(), db2);
    assert!(!st2.vault.is_unlocked().await, "vault must start locked after restart");

    // 1. Delegated cloud account can be listed, scoped for unattended writes, and decrypted without web login or vault unlock.
    let scoped = crate::security::unattended::cloud_scope(&st2, "k-unattended", "cf-del-1").await?;
    let epoch = scoped.vault.epoch().await.unwrap();
    assert_eq!(epoch, "svc-cloud:cf-del-1");
    crate::security::unattended::verify_cloud(&scoped, "k-unattended", "cf-del-1", &epoch).await?;

    let envelope = scoped
        .vault
        .encrypt_background(b"client:req-1", r#"{"action":"write"}"#)
        .await?;
    let roundtrip = scoped.vault.decrypt(b"client:req-1", &envelope).await?;
    assert_eq!(roundtrip.as_str(), r#"{"action":"write"}"#);

    // Verify delegated credential decrypts cleanly via Account::service(&st2) after restart
    let (acc_loaded, del_cipher): (Account, String) = st2
        .db
        .with_conn(|c| {
            let acc = store::load(c, "personal", "cf-del-1")?;
            let del: String = c.query_row(
                "SELECT delegated FROM ws_cloud_accounts WHERE ws='personal' AND id='cf-del-1'",
                [],
                |r| r.get(0),
            )?;
            Ok((acc, del))
        })
        .await?;
    let decrypted_cred = acc_loaded
        .service(&st2)
        .await?
        .decrypt(acc_loaded.aad().as_bytes(), &del_cipher)
        .await?;
    let parsed: Credential = serde_json::from_str(&decrypted_cred)?;
    assert_eq!(parsed.token, delegated_token);

    // 2. Non-delegated cloud account MUST still fail with VAULT_LOCKED (no weakening of isolation).
    let locked_err = crate::security::unattended::cloud_scope(&st2, "k-unattended", "cf-webonly-1")
        .await
        .err()
        .unwrap();
    assert_eq!(locked_err.code(), "VAULT_LOCKED");
    Ok(())
}

#[test]
fn provider_discovery_preserves_legacy_fields_and_separates_netcup_modes() -> AppResult<()> {
    let catalog = providers();
    let providers = catalog.as_array().unwrap();
    assert!(
        providers
            .iter()
            .all(|p| p["capability_scope"] == "implementation")
    );
    let netcup = providers
        .iter()
        .find(|p| p["provider"] == "netcup")
        .unwrap();
    assert_eq!(netcup["fields"], json!(["customer", "key", "secret"]));
    assert_eq!(netcup["capabilities"], json!(["dns", "scp_instances"]));
    let ccp = json!(mode("netcup", "example.org")?);
    let scp = json!(mode("netcup", "scp")?);
    assert_eq!(netcup["modes"], json!([ccp, scp]));
    assert_eq!(ccp["workspace_writes"], json!([]));
    assert_eq!(ccp["api_style"], "action");
    assert_eq!(scp["api_style"], "rest");
    assert_eq!(scp["fields"], json!(["token"]));
    assert_eq!(scp["expiry"], "required");
    assert_eq!(
        scp["workspace_writes"],
        json!(["instance_start", "instance_stop"])
    );
    assert!(mode("unknown", "scp").is_err());

    let mut req: Create = serde_json::from_value(json!({
        "provider":"netcup", "region":"scp", "name":"Fixture", "group_id":"default",
        "credential":{"token":"fixture-only"}
    }))?;
    assert!(req.validate().is_err());
    req.expires = Some(Utc::now().timestamp() + 3600);
    req.validate()?;
    req.extra.push("disks".into());
    assert!(req.validate().is_err());
    req.extra.clear();
    req.region = "example.org".into();
    assert!(req.validate().is_err());
    req.credential = serde_json::from_value(json!({
        "customer":"123", "key":"fixture-key", "secret":"fixture-secret"
    }))?;
    req.expires = None;
    req.validate()?;
    Ok(())
}

#[tokio::test]
async fn unsupported_workspace_writes_fail_before_provider_io() {
    let mut rpc = Mock::new(vec![]);
    for (provider, region, operation) in [
        ("netcup", "example.org", "instance_start"),
        ("netcup", "example.org", "dns_create"),
        ("netcup", "scp", "instance_reboot"),
        ("aliyun", "cn-hangzhou", "instance_unknown"),
        ("tencent", "ap-hongkong", "dns_delete"),
        ("cloudflare", "", "instance_start"),
    ] {
        let mut a = account(provider, &[]);
        a.region = region.into();
        let change = json!({"provider":provider,"region":region,"operation":operation});
        assert!(
            writes::apply(&a, &Credential::default(), &mut rpc, &change)
                .await
                .is_err()
        );
    }
    assert!(rpc.calls.is_empty());
}
