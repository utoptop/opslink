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
        extra: extra.iter().map(|s| s.to_string()).collect(),
        enabled: true,
        version: 1,
        expires: None,
        last_sync: None,
        next_sync: 0,
        status: "unverified".into(),
        delegated: true,
        service_id: None,
        interval_secs: 0,
        scheduled_at: None,
        count: 0,
        summary: json!({}),
    }
}
#[tokio::test]
async fn cloudflare_dns_and_r2_cursor_are_bounded() -> AppResult<()> {
    let mut a = account("cloudflare", &["r2"]);
    a.region = "b".repeat(32);
    let zone = json!({"success":true,"result":[{"id":"a".repeat(32),"account":{"id":a.region},"name":"example.org"}]});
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
        assert_eq!(client::client_cloud_auth(c, "fake")?, ("k".into(),true));
        let accounts=cloud("cloud_accounts_list",json!({}))?;
        assert_eq!(accounts["accounts"].as_array().unwrap().len(),1);
        assert_eq!(accounts["accounts"][0]["account_id"],"a");
        assert!(["sealed","grant","secret","key","service_id","delegated","summary"].iter().all(|name| !accounts.to_string().contains(name)));
        assert!(cloud("cloud_accounts_list", json!({"workspace_id":"another"})).is_err());
        assert!(cloud("cloud_resources_list",json!({"account_id":"b"})).is_err());
        c.execute("UPDATE ws_keys SET host_ids='[\"host1\"]'",[])?;
        assert!(client::client_cloud_auth(c, "fake")?.1);
        assert_eq!(cloud("cloud_accounts_list",json!({}))?,accounts);
        assert!(cloud("cloud_accounts_list",json!({"account_id":"b"})).is_err());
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
