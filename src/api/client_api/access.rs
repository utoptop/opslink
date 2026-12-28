//! Additional key policy is an intersection with v1 scopes, never a replacement.
//! Static targets alone grant SSH, projects, terminal access and all side effects.
use super::*;
use std::collections::BTreeMap;

pub(super) type Actions = BTreeMap<String, Vec<String>>;
// "network" was the original wire value. Accept the explicit tool name on
// new grants too, keeping the existing v1 storage and policy checks intact.
pub(super) fn normalize_scopes(scopes: &mut Vec<String>) {
    for scope in scopes.iter_mut() {
        if scope == "network_probe" {
            *scope = "network".into();
        }
    }
    scopes.sort();
    scopes.dedup();
}
pub(super) fn normalize_tools(tools: &mut Vec<String>) {
    for tool in tools.iter_mut() {
        if matches!(tool.as_str(), "cloud_resources_list" | "cloud_sync_status") {
            *tool = "cloud_api_call".into();
        }
    }
    tools.sort();
    tools.dedup();
}
pub(super) fn normal() -> u8 {
    1
}

#[derive(Clone)]
pub(super) struct Access {
    pub host_tags: Vec<String>,
    pub tools: Vec<String>,
    pub actions: Actions,
    pub priority: u8,
    pub disabled: bool,
    pub version: i64,
    pub serial: i64,
    pub previous: Option<i64>,
}
impl Default for Access {
    fn default() -> Self {
        Self {
            host_tags: vec![],
            tools: vec![],
            actions: Actions::new(),
            priority: normal(),
            disabled: false,
            version: 0,
            serial: 0,
            previous: None,
        }
    }
}
impl Access {
    pub fn from_row(row: &rusqlite::Row<'_>, offset: usize) -> AppResult<Self> {
        let Some(tags) = row.get::<_, Option<String>>(offset)? else {
            // Existing v21 keys without an extension keep their original scope.
            return Ok(Self::default());
        };
        let mut tools: Vec<String> = serde_json::from_str(&row.get::<_, String>(offset + 1)?)?;
        normalize_tools(&mut tools);
        Ok(Self {
            host_tags: serde_json::from_str(&tags)?,
            tools,
            actions: serde_json::from_str(&row.get::<_, String>(offset + 2)?)?,
            priority: row.get(offset + 3)?,
            disabled: row.get(offset + 4)?,
            version: row.get(offset + 5)?,
            serial: row.get(offset + 6)?,
            previous: row.get(offset + 7)?,
        })
    }
    pub fn save(&self, c: &Connection, id: &str) -> AppResult<()> {
        c.execute("INSERT INTO client_access(key_id,host_tags,tools,actions,priority,disabled,serial,version)
           VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(key_id) DO UPDATE SET host_tags=excluded.host_tags,tools=excluded.tools,
           actions=excluded.actions,priority=excluded.priority,disabled=excluded.disabled,serial=excluded.serial,version=excluded.version",
           params![id,json!(self.host_tags).to_string(),json!(self.tools).to_string(),json!(self.actions).to_string(),self.priority,self.disabled,self.serial,self.version])?;
        Ok(())
    }
    pub fn visible_hosts(&self, c: &Connection, hosts: &[String]) -> AppResult<Vec<String>> {
        let mut ids = hosts.to_vec();
        if !self.host_tags.is_empty() {
            let mut q=c.prepare_cached("SELECT h.id FROM hosts h WHERE EXISTS(
                SELECT 1 FROM json_each(h.tags) WHERE type='text' AND value IN (SELECT value FROM json_each(?1))
            ) ORDER BY h.id LIMIT 2049")?;
            let dynamic = q
                .query_map([json!(self.host_tags).to_string()], |r| {
                    r.get::<_, String>(0)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if dynamic.len() > 2048 {
                return Err(limit());
            }
            ids.extend(dynamic);
            ids.sort();
            ids.dedup();
        }
        Ok(ids)
    }
    pub fn validate(&mut self, hosts: &[String], scopes: &[String], direct: bool) -> AppResult<()> {
        self.host_tags.sort();
        self.host_tags.dedup();
        normalize_tools(&mut self.tools);
        for ops in self.actions.values_mut() {
            ops.sort();
            ops.dedup()
        }
        if self.host_tags.len() > 32
            || self.host_tags.iter().any(|t| {
                t.trim() != t
                    || t.is_empty()
                    || t.len() > 80
                    || t.chars().any(char::is_control)
                    || crate::ai::redactor::redact_sensitive(t) != *t
            })
            || (!self.host_tags.is_empty() && !scopes.iter().any(|s| s == "monitor"))
            || (hosts.is_empty()
                && scopes.iter().any(|s| {
                    !is_cloud_scope(s)
                        && !is_github_scope(s)
                        && (s != "monitor" || self.host_tags.is_empty())
                }))
            || hosts.len() > 256
            || scopes.is_empty()
            || scopes.iter().any(|s| !SCOPES.contains(&s.as_str()))
            || self.priority > 2
        {
            return Err(bad("Invalid host, tag, scope or priority"));
        }
        catalog::validate_access(self, scopes, direct)
    }
}

/// Check the presenting token as well as the policy generation, after every
/// asynchronous boundary where results or a side effect may escape.
pub(super) fn current(c: &Connection, id: &str, generation: i64, serial: i64) -> AppResult<Key> {
    let mut key = active(c, id)?;
    if key.generation != generation {
        return Err(unauthorized());
    }
    if serial < 0 {
        oauth::recheck(c, &mut key, serial)?;
    } else if key.access.serial != serial && key.access.previous != Some(serial) {
        return Err(unauthorized());
    }
    key.serial = serial;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_scope_requires_explicit_opt_in() -> AppResult<()> {
        let mut key = Key {
            scopes: vec!["monitor".into(), "diagnose".into(), "operate".into()],
            hosts: vec!["a".into(), "b".into()],
            ..Key::default()
        };
        assert!(!catalog::allowed(&key, "network_probe"));
        key.access.tools = vec!["network_probe".into()];
        assert!(key.access.validate(&key.hosts, &key.scopes, false).is_err());
        key.scopes = vec!["network_probe".into(), "network".into()];
        normalize_scopes(&mut key.scopes);
        assert_eq!(key.scopes, ["network"]);
        key.access
            .actions
            .insert("network_probe".into(), vec!["dns".into()]);
        key.access.validate(&key.hosts, &key.scopes, false)?;
        assert_eq!(catalog::effective_tools(&key), ["network_probe"]);
        let mut args = json!({"host_id":"a","target_id":"b","probe":"dns"});
        catalog::validate(&key, "network_probe", &args)?;
        args["probe"] = json!("tcp");
        assert!(catalog::validate(&key, "network_probe", &args).is_err());
        args["probe"] = json!("dns");
        args["target_id"] = json!("c");
        assert!(catalog::validate(&key, "network_probe", &args).is_err());
        Ok(())
    }

    #[test]
    fn cloud_catalog_does_not_grant_hosts() -> AppResult<()> {
        let mut key = Key { scopes: vec!["cloud.read".into()], ..Key::default() };
        key.access.validate(&[], &key.scopes, false)?;
        assert_eq!(
            catalog::effective_tools(&key),
            ["cloud_accounts_list", "cloud_api_call"]
        );
        assert!(!catalog::allowed(&key, "hosts_list"));
        assert!(!catalog::allowed(&key, "request_wait"));
        assert!(catalog::tools(&key).iter().all(|t| t["annotations"]["readOnlyHint"] == true));
        assert!(key.access.validate(&[], &key.scopes, true).is_err());

        key.scopes.push("cloud.write".into());
        key.access.validate(&[], &key.scopes, true)?;
        assert!(!catalog::allowed(&key, "hosts_list"));
        assert!(catalog::allowed(&key, "request_wait"));
        assert!(catalog::allowed(&key, "request_status"));
        let tools = catalog::tools(&key);
        let list_tool = tools.iter().find(|t| t["name"] == "cloud_accounts_list").unwrap();
        let call_tool = tools.iter().find(|t| t["name"] == "cloud_api_call").unwrap();
        assert_eq!(list_tool["annotations"]["readOnlyHint"], true);
        assert_eq!(call_tool["annotations"]["readOnlyHint"], false);
        assert_eq!(call_tool["annotations"]["destructiveHint"], true);

        key.access.host_tags = vec!["team-a".into()];
        key.scopes.push("monitor".into());
        key.access.validate(&[], &key.scopes, false)?;
        assert!(catalog::allowed(&key, "cloud_api_call"));
        assert!(catalog::allowed(&key, "hosts_list"));
        key.scopes.retain(|s| !is_cloud_scope(s));
        assert!(!catalog::allowed(&key, "cloud_api_call"));
        assert!(!catalog::allowed(&key, "cloud_accounts_list"));
        Ok(())
    }

    #[test]
    fn action_filters_do_not_widen_scopes_or_dynamic_membership() -> AppResult<()> {
        let mut key = Key {
            scopes: vec!["monitor".into(), "containers".into(), "terminal".into()],
            hosts: vec!["static".into()],
            visible_hosts: vec!["static".into(), "tag".into()],
            ..Key::default()
        };
        key.access.tools = vec![
            "fleet_status".into(),
            "host_metrics".into(),
            "container_action".into(),
            "terminal_tail".into(),
        ];
        key.access
            .actions
            .insert("container_action".into(), vec!["restart".into()]);
        key.access.validate(&key.hosts, &key.scopes, false)?;
        assert!(key.permits("host_metrics", "tag"));
        assert!(!key.permits("container_action", "tag"));
        assert!(!key.permits("terminal_tail", "tag"));
        assert!(catalog::allowed(&key, "terminal_tail"));
        assert!(!catalog::allowed(&key, "terminal_send"));
        assert!(!catalog::allowed(&key, "hosts_list"));
        assert!(catalog::allowed(&key, "request_wait"));
        let mut args = json!({"request_id":"change","host_id":"static","container_id":"hello","action":"restart"});
        catalog::check_write(&key, "container_action", &args)?;
        args["action"] = json!("start");
        assert!(catalog::check_write(&key, "container_action", &args).is_err());
        args["action"] = json!("restart");
        args["host_id"] = json!("tag");
        assert!(catalog::check_write(&key, "container_action", &args).is_err());
        key.access.tools.push("server_exec".into());
        assert!(key.access.validate(&key.hosts, &key.scopes, false).is_err());
        key.access.tools = vec!["terminal_tail".into()];
        key.access.actions.clear();
        assert!(!catalog::allowed(&key, "request_wait"));
        assert!(key.access.validate(&key.hosts, &key.scopes, true).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn legacy_serial_is_retired_independently_of_policy() -> AppResult<()> {
        let db = Database::open_in_memory()?;
        db.with_conn(|c|{
            c.execute_batch(r#"INSERT INTO users(username,role,password) VALUES('owner','admin','');
                INSERT INTO hosts(id,name,hostname,port,username,auth_type,created_at,updated_at,tags)
                VALUES('h','test','127.0.0.1',0,'test','password','','','["qa"]');
                INSERT INTO client_keys(id,owner,name,digest,hint,scopes,expires) VALUES('key','owner','test','old','test','["monitor","shell"]',unixepoch()+60);
                INSERT INTO client_targets VALUES('key','h');
                INSERT INTO client_requests(id,key_id,request_id,host_id,tool,digest,stamp,payload,status,mode)
                    VALUES('legacy','key','legacy','h','server_exec','digest','stamp','cipher','pending','approval'),
                          ('after','key','after','h','server_exec','digest','stamp','cipher','pending','approval');
                INSERT INTO client_admissions VALUES('after',1,1);
                INSERT INTO client_ssh_grants(key_id,host_id,generation,epoch,binding,sealed) VALUES('key','h','generation','epoch','binding','cipher');"#)?;
            assert!(current(c,"key",0,0)?.host("h"));
            assert!(current(c,"key",0,1).is_err());
            c.execute_batch("INSERT INTO client_access(key_id,serial) VALUES('key',1);
                INSERT INTO client_previous VALUES('key','old','hint',0,unixepoch()+20);
                UPDATE client_keys SET digest='new';")?;
            current(c,"key",0,0)?;
            current(c,"key",0,1)?;
            c.execute("DELETE FROM client_previous",[])?;
            assert!(current(c,"key",0,0).is_err());
            current(c,"key",0,1)?;
            let pending=|id:&str|c.query_row("SELECT status='pending' FROM client_requests WHERE id=?",[id],|r|r.get::<_,bool>(0));
            assert!(!pending("legacy")? && pending("after")?);
            assert_eq!(c.query_row("SELECT count(*) FROM client_ssh_grants",[],|r|r.get::<_,i64>(0))?,1);
            c.execute("UPDATE client_keys SET generation=1",[])?;
            assert!(current(c,"key",0,1).is_err());
            assert!(!pending("after")?);
            assert_eq!(c.query_row("SELECT count(*) FROM client_ssh_grants",[],|r|r.get::<_,i64>(0))?,0);
            c.execute("UPDATE client_access SET disabled=1",[])?;
            assert!(active(c,"key").is_err());
            Ok(())
        }).await
    }

    #[tokio::test]
    async fn cloud_mcp_read_only_write_isolation_approval_and_audit() -> AppResult<()> {
        let db = Database::open_in_memory()?;
        let st = AppState::new(crate::config::Config::from_env(), db.clone());
        st.vault
            .setup(&db, zeroize::Zeroizing::new("local-fixture-pass".into()))
            .await?;

        let cf_aad = json!(["opslink-cloud-v1","personal","cf-1","default","cloudflare","",[],null]).to_string();
        let ali_aad = json!(["opslink-cloud-v1","personal","ali-1","default","aliyun","cn-hangzhou",[],null]).to_string();
        let cf_cipher = st
            .vault
            .encrypt(
                cf_aad.as_bytes(),
                &json!({"token":"cf-super-secret-token-123456"}).to_string(),
            )
            .await?;
        let ali_cipher = st
            .vault
            .encrypt(
                ali_aad.as_bytes(),
                &json!({"key":"LTAI5tFixtureKey123","secret":"aliyun-super-secret-123456"}).to_string(),
            )
            .await?;

        db.with_conn(move |c| {
            c.execute_batch(r#"
                INSERT INTO users(username,role,password) VALUES('owner','admin','');
                INSERT OR IGNORE INTO ws_members(ws,username,role,group_ids) VALUES('personal','owner','owner','[]');
                INSERT INTO client_keys(id,owner,name,digest,hint,scopes,expires,direct) VALUES
                    ('k-read','owner','Cloud Read','d-read','olk_r','["cloud.read"]',unixepoch()+3600,0),
                    ('k-write','owner','Cloud RW','d-write','olk_w','["cloud.read","cloud.write"]',unixepoch()+3600,0);
            "#)?;
            c.execute(
                "INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,encrypted,enabled,status) VALUES('personal','cf-1','default','Prod CF','cloudflare','',?,1,'synced')",
                [&cf_cipher],
            )?;
            c.execute(
                "INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,encrypted,enabled,status) VALUES('personal','ali-1','default','Prod Ali','aliyun','cn-hangzhou',?,1,'synced')",
                [&ali_cipher],
            )?;
            c.execute(
                "INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,encrypted,enabled,status) VALUES('personal','cf-off','default','Disabled CF','cloudflare','',?,0,'disabled')",
                [&cf_cipher],
            )?;
            Ok(())
        })
        .await?;

        let read_key = db.with_conn(|c| active(c, "k-read")).await?;
        let write_key = db.with_conn(|c| active(c, "k-write")).await?;

        // 1. MCP tools/list exposes only the 2 generic cloud tools for cloud.read
        let headers = axum::http::HeaderMap::new();
        let list_resp = protocol::mcp(
            &st,
            &read_key,
            &headers,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        )
        .await?;
        let list_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(list_resp.into_body(), 65536).await.unwrap(),
        )?;
        let tool_names: Vec<&str> = list_json["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(tool_names, ["cloud_accounts_list", "cloud_api_call"]);

        // 2. cloud_accounts_list returns strict masked metadata and allowed_levels
        let acc_read = catalog::dispatch(&st, &read_key, "cloud_accounts_list", json!({})).await?;
        let text = acc_read.to_string();
        assert!(!text.contains("cf-super-secret") && !text.contains("LTAI5tFixtureKey123") && !text.contains("aliyun-super-secret"));
        let rows = acc_read["accounts"].as_array().unwrap();
        let cf_row = rows.iter().find(|r| r["account_id"] == "cf-1").unwrap();
        let off_row = rows.iter().find(|r| r["account_id"] == "cf-off").unwrap();
        assert_eq!(cf_row["provider"], "cloudflare");
        assert_eq!(cf_row["enabled"], true);
        assert_eq!(cf_row["allowed_levels"], json!(["read"]));
        assert_eq!(off_row["allowed_levels"], json!([]));

        let acc_write = catalog::dispatch(&st, &write_key, "cloud_accounts_list", json!({})).await?;
        let cf_row_w = acc_write["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["account_id"] == "cf-1")
            .unwrap();
        assert_eq!(cf_row_w["allowed_levels"], json!(["read", "write"]));

        // 3. Key without cloud.write gets explicit 403 on write/delete calls (even without request_id)
        for write_args in [
            json!({"account_id":"cf-1","method":"POST","path":"/zones/z1/dns_records","body":{"type":"A"}}),
            json!({"account_id":"cf-1","method":"DELETE","path":"/zones/z1/dns_records/r1"}),
            json!({"account_id":"ali-1","service":"alidns","action":"AddDomainRecord"}),
            json!({"account_id":"ali-1","service":"ecs","action":"DeleteInstance"}),
        ] {
            let err = catalog::dispatch(&st, &read_key, "cloud_api_call", write_args.clone())
                .await
                .unwrap_err();
            assert_eq!(err.status_code(), StatusCode::FORBIDDEN, "{write_args}");
            assert_eq!(err.code(), "CLIENT_SCOPE");
            match err {
                AppError::Structured { message, details, .. } => {
                    assert!(message.contains("cloud.write"), "{message}");
                    assert_eq!(details["missing_scope"], "cloud.write");
                }
                other => panic!("unexpected error: {other:?}"),
            }
        }

        // 4. Write without request_id auto-generates an idempotent request_id and enters approval for high-risk deletes
        let auto_del = catalog::dispatch(
            &st,
            &write_key,
            "cloud_api_call",
            json!({"account_id":"cf-1","method":"DELETE","path":"/zones/z1/dns_records/r0"}),
        )
        .await?;
        assert_eq!(auto_del["status"], "pending");
        assert!(auto_del["request_id"].as_str().is_some_and(|s| s.starts_with("cloud-")));

        // 5. High-risk deletes default to OpsLink panel approval, support idempotency, request_status, and audit redaction
        let del_args = json!({
            "account_id": "cf-1",
            "method": "DELETE",
            "path": "/zones/z1/dns_records/r1",
            "body": {"comment": "cleanup", "password": "top-secret-password-value"},
            "request_id": "cf-del-001"
        });
        let pending = catalog::dispatch(&st, &write_key, "cloud_api_call", del_args.clone()).await?;
        assert_eq!(pending["status"], "pending");
        assert_eq!(pending["state"], "pending_approval");
        assert_eq!(pending["mode"], "approval");
        assert_eq!(pending["host_id"], "cloud:cf-1");

        // Idempotent replay with same request_id + same args returns same pending record
        let replay = catalog::dispatch(&st, &write_key, "cloud_api_call", del_args).await?;
        assert_eq!(replay["id"], pending["id"]);

        // Reusing request_id with different args returns 409 Conflict
        let conflict = catalog::dispatch(
            &st,
            &write_key,
            "cloud_api_call",
            json!({"account_id":"cf-1","method":"DELETE","path":"/zones/z1/dns_records/other","request_id":"cf-del-001"}),
        )
        .await
        .unwrap_err();
        assert_eq!(conflict.status_code(), StatusCode::CONFLICT);

        // request_status works for cloud:<account_id> target
        let checked = catalog::dispatch(
            &st,
            &write_key,
            "request_status",
            json!({"request_id": "cf-del-001"}),
        )
        .await?;
        assert_eq!(checked["status"], "pending");
        assert_eq!(checked["tool"], "cloud_api_call");

        // Aliyun high-risk actions (Delete*, Terminate*, Release*) also default to panel approval
        for (idx, act) in ["DeleteDomainRecord", "TerminateInstance", "ReleaseEipAddress"].iter().enumerate() {
            let r = catalog::dispatch(
                &st,
                &write_key,
                "cloud_api_call",
                json!({"account_id":"ali-1","service":"ecs","action":act,"request_id":format!("ali-hr-{idx}")}),
            )
            .await?;
            assert_eq!(r["status"], "pending", "{act}");
            assert_eq!(r["mode"], "approval", "{act}");
        }

        // Verify audit_logs recorded the write with redacted request body
        let details_json: String = db
            .with_conn(|c| {
                Ok(c.query_row(
                    "SELECT details_json FROM audit_logs WHERE action='cloud_api_call' AND status='pending' AND host_id='cloud:cf-1' ORDER BY id DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )?)
            })
            .await?;
        assert!(details_json.contains("/zones/z1/dns_records/r1"));
        assert!(details_json.contains("[REDACTED]"));
        assert!(!details_json.contains("top-secret-password-value"));
        Ok(())
    }

    #[tokio::test]
    async fn cloud_service_account_instant_activation_error_codes_and_logs() -> AppResult<()> {
        let db = Database::open_in_memory()?;
        let st = AppState::new(crate::config::Config::from_env(), db.clone());
        st.vault
            .setup(&db, zeroize::Zeroizing::new("local-fixture-pass".into()))
            .await?;
        let cf_aad = json!(["opslink-cloud-v1","personal","cf-1","default","cloudflare","",[],null]).to_string();
        let cf_cipher = st
            .vault
            .encrypt(
                cf_aad.as_bytes(),
                &json!({"token":"cf-secret-token-abcdef"}).to_string(),
            )
            .await?;
        let big_log = format!("ok line\npassword=super-secret-value\n{}", "L".repeat(40_000));
        db.with_conn(move |c| {
            c.execute_batch(r#"
                INSERT INTO users(username,role,password) VALUES('owner','admin','');
                INSERT OR IGNORE INTO ws_members(ws,username,role,group_ids) VALUES('personal','owner','owner','[]');
                INSERT INTO hosts(id,name,hostname,port,username,auth_type,created_at,updated_at)
                VALUES('h-allowed','Allowed','127.0.0.1',22,'root','password','',''),
                      ('h-other','Other','127.0.0.2',22,'root','password','','');
                INSERT INTO client_keys(id,owner,name,digest,hint,scopes,expires,direct)
                VALUES('k-logs','owner','Logs Key','d-logs','olk_l','["monitor","logs","cloud.read"]',unixepoch()+3600,0);
                INSERT INTO client_targets VALUES('k-logs','h-allowed');
                INSERT INTO client_access(key_id,tools) VALUES('k-logs','["hosts_list","host_metrics","cloud_resources_list","container_logs","job_logs"]');
                INSERT INTO ws_services(ws,id,name,permissions,group_ids)
                VALUES('personal','svc-1','Svc','["cloud.read","cloud.write"]','["default"]');
                INSERT INTO ws_keys(id,ws,service_id,name,hint,digest,expires,permissions,group_ids,host_ids)
                VALUES('wk-1','personal','svc-1','Static Cloud Key','ows_1','digest-wk1',unixepoch()+3600,'["cloud.read"]','["default"]','["h-allowed"]');
            "#)?;
            c.execute(
                "INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,encrypted,enabled,status) VALUES('personal','cf-1','default','CF','cloudflare','',?,1,'synced')",
                [&cf_cipher],
            )?;
            c.execute(
                "INSERT INTO jobs(id,kind,target,actor,finished,status,report) VALUES(101,'compose.up','h-allowed · web','owner',unixepoch(),'success',?)",
                [&big_log],
            )?;
            c.execute(
                "INSERT INTO jobs(id,kind,target,actor,finished,status,report) VALUES(102,'compose.up','h-other · web','owner',unixepoch(),'success','other secret')",
                [],
            )?;
            Ok(())
        })
        .await?;

        // 1. Legacy cloud_resources_list in client_access.tools auto-migrates to cloud_api_call
        let logs_key = db.with_conn(|c| active(c, "k-logs")).await?;
        assert!(catalog::allowed(&logs_key, "cloud_api_call"));
        assert!(catalog::allowed(&logs_key, "job_logs"));
        assert!(catalog::allowed(&logs_key, "container_logs"));

        // 2. A key may not infer which out-of-scope host IDs exist. A
        // missing target within a previously loaded grant still returns 404.
        assert_eq!(
            catalog::dispatch(&st, &logs_key, "nonexistent_tool", json!({}))
                .await
                .unwrap_err()
                .status_code(),
            StatusCode::NOT_FOUND
        );
        for host_id in ["no-such-host", "h-other"] {
            let error = catalog::dispatch(&st, &logs_key, "host_metrics", json!({"host_id": host_id}))
                .await
                .unwrap_err();
            assert_eq!(error.status_code(), StatusCode::FORBIDDEN);
            assert_eq!(error.code(), "CLIENT_SCOPE");
        }
        let mut stale_key = logs_key.clone();
        stale_key.hosts.push("no-such-host".into());
        assert_eq!(
            catalog::dispatch(&st, &stale_key, "host_metrics", json!({"host_id":"no-such-host"}))
                .await
                .unwrap_err()
                .status_code(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            catalog::dispatch(
                &st,
                &logs_key,
                "cloud_api_call",
                json!({"account_id": "no-such-acct", "method": "GET", "path": "/zones"})
            )
            .await
            .unwrap_err()
            .status_code(),
            StatusCode::NOT_FOUND
        );

        // 3. job_logs: 404 unknown job, 403 other host's job, 200 redacted & truncated <= 32 KiB
        assert_eq!(
            catalog::dispatch(&st, &logs_key, "job_logs", json!({"job_id": 999}))
                .await
                .unwrap_err()
                .status_code(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            catalog::dispatch(&st, &logs_key, "job_logs", json!({"job_id": 102}))
                .await
                .unwrap_err()
                .status_code(),
            StatusCode::FORBIDDEN
        );
        let jlog = catalog::dispatch(&st, &logs_key, "job_logs", json!({"job_id": 101})).await?;
        assert_eq!(jlog["truncated"], true);
        assert!(jlog["returned_bytes"].as_u64().unwrap() <= 32_768);
        assert!(!jlog["log"].as_str().unwrap().contains("super-secret-value"));
        assert!(jlog["log"].as_str().unwrap().contains("[REDACTED]"));

        // 4. container_logs validates tail/since/filter safely
        catalog::validate(
            &logs_key,
            "container_logs",
            &json!({"host_id":"h-allowed","container_id":"abcd1234","tail":100,"since":"10m","filter":"err"}),
        )?;
        assert!(
            catalog::validate(
                &logs_key,
                "container_logs",
                &json!({"host_id":"h-allowed","container_id":"abcd1234","since":"10m;rm -rf /"}),
            )
            .is_err()
        );

        // 5. Workspace service key (`ows_`) with static host_ids: editing cloud.write takes effect immediately
        let (wk_id, r0, w0) = db
            .with_conn(|c| crate::api::workspaces::client_cloud_auth(c, "digest-wk1"))
            .await?;
        assert_eq!((wk_id.as_str(), r0, w0), ("wk-1", true, false));
        db.with_conn(|c| {
            c.execute(
                "UPDATE ws_keys SET permissions='[\"cloud.read\",\"cloud.write\"]' WHERE id='wk-1'",
                [],
            )?;
            Ok(())
        })
        .await?;
        let (_, r1, w1) = db
            .with_conn(|c| crate::api::workspaces::client_cloud_auth(c, "digest-wk1"))
            .await?;
        assert_eq!((r1, w1), (true, true));
        let ws_key = db.with_conn(|c| iam::workspace_key(c, "digest-wk1")).await?;
        let mut stale_ws_key = ws_key.clone();
        stale_ws_key.generation -= 1;
        assert_eq!(catalog::dispatch(&st, &stale_ws_key, "cloud_accounts_list", json!({}))
            .await.unwrap_err().status_code(), StatusCode::UNAUTHORIZED);
        let ws_accounts = catalog::dispatch(&st, &ws_key, "cloud_accounts_list", json!({})).await?;
        assert_eq!(ws_accounts["accounts"][0]["allowed_levels"], json!(["read", "write"]));

        // 6. probe.py returns explicit dependency_missing when command is absent
        let py = ["/usr/bin/python3", "/opt/homebrew/bin/python3", "/usr/local/bin/python3"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
            .unwrap_or("python3");
        let probe_out = std::process::Command::new(py)
            .env("PATH", "/nonexistent")
            .args([
                "-c",
                include_str!("probe.py"),
                "traceroute",
                "1.1.1.1",
                "443",
                "4",
                "1",
            ])
            .output()
            .unwrap();
        assert!(probe_out.status.success());
        let parsed_probe: Value = serde_json::from_slice(&probe_out.stdout)?;
        assert_eq!(parsed_probe["ok"], false);
        assert_eq!(parsed_probe["error"], "dependency_missing");
        assert!(parsed_probe["missing_command"].as_str().unwrap().starts_with("traceroute"));
        Ok(())
    }

    #[tokio::test]
    async fn openapi_permission_filtering_tool_hints_job_logs_and_service_logs() -> AppResult<()> {
        let db = crate::db::Database::open_in_memory()?;
        let st = AppState::new(crate::config::Config::from_env(), db.clone());
        st.vault
            .setup(&db, zeroize::Zeroizing::new("test-passphrase-305".into()))
            .await?;

        let tok_monitor = "olk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; // len 47
        let tok_cloud = "olk_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"; // len 47
        assert_eq!(tok_monitor.len(), 47);
        assert_eq!(tok_cloud.len(), 47);
        let d_mon = crate::security::auth::hash_session_token(tok_monitor);
        let d_cld = crate::security::auth::hash_session_token(tok_cloud);

        let encrypted_res = st
            .vault
            .encrypt(
                b"client-result:req-real-1",
                &json!({
                    "exit_code": 0,
                    "stdout": "real command output line\nAuthorization: Bearer secret-job-token-9999",
                    "stderr": "minor warning line"
                })
                .to_string(),
            )
            .await?;

        db.with_conn(move |c| {
            c.execute_batch(
                "INSERT INTO users(username,role,password) VALUES('owner','admin','hash');
                 INSERT INTO hosts(id,name,hostname,port,username,auth_type,tags,notes,created_at,updated_at)
                 VALUES('h-1','Host1','10.0.0.1',22,'root','private_key','[]','','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z');",
            )?;
            c.execute(
                "INSERT INTO client_keys(id,owner,name,digest,hint,scopes,direct,expires) VALUES('k-mon','owner','MonitorOnly',?,'olk_aaaa','[\"monitor\"]',0,unixepoch()+3600)",
                [d_mon],
            )?;
            c.execute(
                "INSERT INTO client_targets(key_id,host_id) VALUES('k-mon','h-1')",
                [],
            )?;
            c.execute(
                "INSERT INTO client_keys(id,owner,name,digest,hint,scopes,direct,expires) VALUES('k-cld','owner','CloudRead',?,'olk_bbbb','[\"cloud.read\"]',0,unixepoch()+3600)",
                [d_cld],
            )?;
            c.execute(
                "INSERT INTO client_keys(id,owner,name,digest,hint,scopes,direct,expires) VALUES('k-logs2','owner','LogsKey','d-logs2','olk_logs','[\"logs\"]',0,unixepoch()+3600)",
                [],
            )?;
            c.execute(
                "INSERT INTO client_targets(key_id,host_id) VALUES('k-logs2','h-1')",
                [],
            )?;
            c.execute(
                "INSERT INTO client_requests(id,key_id,request_id,host_id,tool,digest,stamp,payload,status,mode,finished,result) \
                 VALUES('req-real-1','k-mon','r1','h-1','server_exec','d','s','','success','direct',unixepoch(),?)",
                [encrypted_res],
            )?;
            c.execute(
                "INSERT INTO jobs(id,kind,target,actor,finished,status,report) \
                 VALUES(201,'client.server_exec','h-1','owner',unixepoch(),'success','API · req-real-1')",
                [],
            )?;
            c.execute(
                "INSERT INTO jobs(id,kind,target,actor,finished,status,report) \
                 VALUES(202,'client.server_exec','h-1','owner',unixepoch(),'success','API · req-expired\nfallback persisted stdout')",
                [],
            )?;
            Ok(())
        })
        .await?;

        // 1. Audit ALL 37 tools' readOnlyHint / destructiveHint / _meta.writes / _meta.destructive
        let full_key = Key {
            id: "k-full".into(),
            owner: "owner".into(),
            scopes: SCOPES.iter().map(|s| s.to_string()).collect(),
            hosts: vec!["h-1".into()],
            visible_hosts: vec!["h-1".into()],
            ..Key::default()
        };
        let all_tools = catalog::tools(&full_key);
        assert_eq!(all_tools.len(), 37);
        let mutating_names = [
            "terminal_send",
            "server_exec",
            "container_action",
            "compose_action",
            "postgres_action",
            "service_deploy",
            "cloud_api_call",
            "github_api_call",
            "github_operation",
        ];
        for tool in &all_tools {
            let name = tool["name"].as_str().unwrap();
            let expect_write = mutating_names.contains(&name);
            assert_eq!(
                tool["annotations"]["readOnlyHint"], !expect_write,
                "readOnlyHint mismatch on {name}"
            );
            assert_eq!(
                tool["annotations"]["destructiveHint"], expect_write,
                "destructiveHint mismatch on {name}"
            );
            assert_eq!(tool["_meta"]["writes"], expect_write, "_meta.writes mismatch on {name}");
            assert_eq!(
                tool["_meta"]["destructive"], expect_write,
                "_meta.destructive mismatch on {name}"
            );
        }
        // Specifically verify file_read, file_list and service_preview are read-only & non-destructive
        for ro in ["file_read", "file_list", "service_preview"] {
            let t = all_tools.iter().find(|x| x["name"] == ro).unwrap();
            assert_eq!(t["annotations"]["readOnlyHint"], true, "{ro}");
            assert_eq!(t["annotations"]["destructiveHint"], false, "{ro}");
        }
        // cloud_api_call without cloud.write is read-only
        let cloud_ro_key = Key {
            id: "k-cr".into(),
            scopes: vec!["cloud.read".into()],
            ..Key::default()
        };
        let cf_ro = catalog::tools(&cloud_ro_key)
            .into_iter()
            .find(|t| t["name"] == "cloud_api_call")
            .unwrap();
        assert_eq!(cf_ro["annotations"]["readOnlyHint"], true);
        assert_eq!(cf_ro["annotations"]["destructiveHint"], false);

        // github_api_call without github.write is read-only
        let gh_ro_key = Key {
            id: "k-gr".into(),
            scopes: vec!["github.read".into()],
            ..Key::default()
        };
        let gh_ro = catalog::tools(&gh_ro_key)
            .into_iter()
            .find(|t| t["name"] == "github_api_call")
            .unwrap();
        assert_eq!(gh_ro["annotations"]["readOnlyHint"], true);
        assert_eq!(gh_ro["annotations"]["destructiveHint"], false);

        // 2. OpenAPI dynamic filtering by Bearer key vs unauthenticated scope descriptions
        let pub_api = protocol::openapi_filtered("https://ops.example.org", &all_tools, false);
        assert_eq!(pub_api["paths"].as_object().unwrap().len(), 37);
        for (path, item) in pub_api["paths"].as_object().unwrap() {
            let desc = item["post"]["description"].as_str().unwrap_or("");
            assert!(
                desc.contains("Required scope:"),
                "missing scope in unauthenticated OpenAPI description for {path}: {desc}"
            );
        }
        assert_eq!(
            pub_api["paths"]["/api/v1/client/tools/file_read"]["post"]["x-openai-isConsequential"],
            false
        );
        assert_eq!(
            pub_api["paths"]["/api/v1/client/tools/file_list"]["post"]["x-openai-isConsequential"],
            false
        );

        let mut h_mon = HeaderMap::new();
        h_mon.insert("authorization", format!("Bearer {tok_monitor}").parse().unwrap());
        let authed_mon = authenticate_headers(&st, &h_mon, "/api/v1/client/openapi.json").await?;
        let mon_api = protocol::openapi_filtered("https://ops.example.org", &catalog::tools(&authed_mon), true);
        let mon_paths = mon_api["paths"].as_object().unwrap();
        assert!(mon_paths.contains_key("/api/v1/client/tools/fleet_status"));
        assert!(!mon_paths.contains_key("/api/v1/client/tools/cloud_accounts_list"));
        assert!(!mon_paths.contains_key("/api/v1/client/tools/cloud_api_call"));
        assert!(!mon_paths.contains_key("/api/v1/client/tools/server_exec"));

        let mut h_cld = HeaderMap::new();
        h_cld.insert("authorization", format!("Bearer {tok_cloud}").parse().unwrap());
        let authed_cld = authenticate_headers(&st, &h_cld, "/api/v1/client/openapi.json").await?;
        let cld_api = protocol::openapi_filtered("https://ops.example.org", &catalog::tools(&authed_cld), true);
        let cld_paths = cld_api["paths"].as_object().unwrap();
        assert_eq!(cld_paths.len(), 2);
        assert!(cld_paths.contains_key("/api/v1/client/tools/cloud_accounts_list"));
        assert!(cld_paths.contains_key("/api/v1/client/tools/cloud_api_call"));
        assert_eq!(
            cld_paths["/api/v1/client/tools/cloud_api_call"]["post"]["x-openai-isConsequential"],
            false
        );

        let mut h_bad = HeaderMap::new();
        h_bad.insert("authorization", "Bearer olk_invalid0000000000000000000000000000000000".parse().unwrap());
        assert_eq!(
            authenticate_headers(&st, &h_bad, "/api/v1/client/openapi.json")
                .await
                .err()
                .unwrap()
                .status_code(),
            StatusCode::UNAUTHORIZED
        );

        // 3. job_logs resolves real decrypted stdout/stderr (redacted, no bare "API · <id>")
        let logs_key = Key {
            id: "k-logs2".into(),
            owner: "owner".into(),
            scopes: vec!["logs".into()],
            hosts: vec!["h-1".into()],
            visible_hosts: vec!["h-1".into()],
            ..Key::default()
        };
        let jl1 = catalog::dispatch(&st, &logs_key, "job_logs", json!({"job_id": 201})).await?;
        let log1 = jl1["log"].as_str().unwrap();
        assert!(log1.contains("real command output line"), "log1={log1}");
        assert!(log1.contains("minor warning line"), "log1={log1}");
        assert!(!log1.contains("API · req-real-1"), "should not return stub header");
        assert!(!log1.contains("secret-job-token-9999"), "secret must be redacted");
        assert_eq!(jl1["exit_code"], 0);
        assert_eq!(jl1["stdout"].as_str().unwrap().contains("real command output line"), true);
        assert_eq!(jl1["stderr"], "minor warning line");
        assert_eq!(jl1["result_locked"], false);

        // Fallback when client_requests row is gone/expired but persisted lines exist
        let jl2 = catalog::dispatch(&st, &logs_key, "job_logs", json!({"job_id": 202})).await?;
        assert_eq!(jl2["log"], "fallback persisted stdout");

        // 4. service_logs returns 404 NOT_FOUND when systemd unit does not exist
        let cmd = catalog::build_service_logs_command("nonexistent.service", 50);
        assert!(cmd.contains("LoadState") && cmd.contains("OPSLINK_UNIT_NOT_FOUND"));
        let missing_err = catalog::interpret_service_logs(
            "nonexistent.service",
            crate::ssh::ExecOutput {
                exit_code: Some(44),
                stdout: String::new(),
                stderr: "OPSLINK_UNIT_NOT_FOUND\n".into(),
                truncated: false,
                stdout_bytes: 0,
                stderr_bytes: 23,
                stdout_truncated: false,
                stderr_truncated: false,
            },
        )
        .unwrap_err();
        assert_eq!(missing_err.status_code(), StatusCode::NOT_FOUND);
        assert!(missing_err.to_string().contains("nonexistent.service"));

        let ok_svc = catalog::interpret_service_logs(
            "sshd.service",
            crate::ssh::ExecOutput {
                exit_code: Some(0),
                stdout: "2026-12-21 sshd started\n".into(),
                stderr: String::new(),
                truncated: false,
                stdout_bytes: 24,
                stderr_bytes: 0,
                stdout_truncated: false,
                stderr_truncated: false,
            },
        )?;
        assert_eq!(ok_svc["exit_code"], 0);
        assert!(ok_svc["stdout"].as_str().unwrap().contains("sshd started"));
        Ok(())
    }

    #[tokio::test]
    async fn v306_structured_compose_logs_pagination_batch_and_mcp_errors() -> AppResult<()> {
        // 1. Structured compose_list parser (JSON array and NDJSON)
        let arr_projects = catalog::parse_compose_list(
            r#"[{"Name":"opslink","Status":"running(2)","ConfigFiles":"/srv/opslink/docker-compose.yml"},{"Name":"blog","Status":"exited(1)","ConfigFiles":"/srv/blog/compose.yml, /srv/blog/override.yml"}]"#,
        );
        assert_eq!(arr_projects.len(), 2);
        assert_eq!(arr_projects[0]["name"], "opslink");
        assert_eq!(arr_projects[0]["state"], "running");
        assert_eq!(arr_projects[0]["service_count"], 2);
        assert_eq!(arr_projects[1]["state"], "exited");
        assert_eq!(arr_projects[1]["config_files"].as_array().unwrap().len(), 2);

        let ndjson_projects = catalog::parse_compose_list(
            "{\"Name\":\"alpha\",\"Status\":\"running(1), exited(1)\",\"ConfigFiles\":\"/opt/a.yml\"}\n{\"Name\":\"beta\",\"Status\":\"paused(1)\",\"ConfigFiles\":\"/opt/b.yml\"}\n",
        );
        assert_eq!(ndjson_projects.len(), 2);
        assert_eq!(ndjson_projects[0]["state"], "mixed");
        assert_eq!(ndjson_projects[1]["state"], "paused");

        // 2. file_read & file_list produce non-empty redacted job reports
        let fr_report = actions::format_persisted_job_report(
            "req-fr-1",
            "file_read",
            &json!({"content":"server_name example.org\npassword=supersecret123","size":46,"offset":0,"bytes_read":46,"eof":true}),
        );
        assert!(fr_report.contains("file_read:"));
        assert!(fr_report.contains("server_name example.org"));
        assert!(!fr_report.contains("supersecret123"));

        let fl_report = actions::format_persisted_job_report(
            "req-fl-1",
            "file_list",
            &json!({"cwd":"/etc/nginx","entries":[{"name":"nginx.conf","kind":"file","permissions_rwx":"-rw-r--r--","size":1234}]}),
        );
        assert!(fl_report.contains("file_list: /etc/nginx (1 entries)"));
        assert!(fl_report.contains("nginx.conf"));

        // 3. service_logs with since, filter & pagination
        let svc_cmd = catalog::build_service_logs_command_with_since("nginx.service", 100, Some("15m"));
        assert!(svc_cmd.contains("--since='-15m'"));
        let paged_svc = catalog::interpret_service_logs_paged(
            "nginx.service",
            crate::ssh::ExecOutput {
                exit_code: Some(0),
                stdout: "INFO boot\nERROR one\nINFO mid\nERROR two\nERROR three\n".into(),
                stderr: String::new(),
                truncated: false,
                stdout_bytes: 50,
                stderr_bytes: 0,
                stdout_truncated: false,
                stderr_truncated: false,
            },
            "error",
            1,
            Some(1),
        )?;
        assert_eq!(paged_svc["total_lines"], 3);
        assert_eq!(paged_svc["returned_lines"], 1);
        assert_eq!(paged_svc["stdout"], "ERROR two");
        assert_eq!(paged_svc["next_offset"], 2);
        assert_eq!(paged_svc["has_more"], true);

        // 4. job_logs batch query (job_ids) + file_read/file_list non-empty + pagination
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
            .setup(&st.db, zeroize::Zeroizing::new("test-master-306".into()))
            .await?;
        let fr_rep_clone = fr_report.clone();
        let fl_rep_clone = fl_report.clone();
        st.db
            .with_conn(move |c| {
                c.execute("INSERT INTO users(username,role,password) VALUES('owner','admin','h')", [])?;
                c.execute("INSERT INTO hosts(id,name,hostname,port,username,auth_type,created_at,updated_at) VALUES('h-1','Host 1','127.0.0.1',22,'root','password','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')", [])?;
                c.execute(
                    "INSERT INTO client_keys(id,owner,name,digest,hint,scopes,direct,expires) \
                     VALUES('k-306','owner','Key306','dig-306','olk_306','[\"logs\",\"monitor\"]',0,unixepoch()+3600)",
                    [],
                )?;
                c.execute("INSERT INTO client_targets(key_id,host_id) VALUES('k-306','h-1')", [])?;
                c.execute(
                    "INSERT INTO jobs(id,kind,target,actor,started,finished,status,report) VALUES(301,'client.file_read','h-1','owner',1000,1001,'success',?)",
                    [fr_rep_clone],
                )?;
                c.execute(
                    "INSERT INTO jobs(id,kind,target,actor,started,finished,status,report) VALUES(302,'client.file_list','h-1','owner',1002,1003,'success',?)",
                    [fl_rep_clone],
                )?;
                Ok(())
            })
            .await?;

        let logs_key = Key {
            id: "k-306".into(),
            owner: "owner".into(),
            scopes: vec!["logs".into(), "monitor".into()],
            hosts: vec!["h-1".into()],
            visible_hosts: vec!["h-1".into()],
            ..Key::default()
        };
        let batch = catalog::dispatch(&st, &logs_key, "job_logs", json!({"job_ids": [301, 302]})).await?;
        assert_eq!(batch["count"], 2);
        assert_eq!(batch["items"][0]["job_id"], 301);
        assert!(batch["items"][0]["log"].as_str().unwrap().contains("server_name example.org"));
        assert_eq!(batch["items"][1]["job_id"], 302);
        assert!(batch["items"][1]["log"].as_str().unwrap().contains("nginx.conf"));

        // 5. Explicit denial reason includes missing_scope and denied_tool / denied_host
        let err_scope = catalog::dispatch(&st, &logs_key, "cloud_accounts_list", json!({}))
            .await
            .err()
            .unwrap();
        assert_eq!(err_scope.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(err_scope.details().unwrap()["missing_scope"], "cloud.read");
        assert_eq!(err_scope.details().unwrap()["denied_tool"], "cloud_accounts_list");

        // 6. Instant permission refresh & MCP tool_result structured error compatibility (isError: true)
        let mut updated = logs_key.clone();
        assert!(!catalog::effective_tools(&updated).contains(&"cloud_accounts_list"));
        updated.scopes.push("cloud.read".into());
        assert!(catalog::effective_tools(&updated).contains(&"cloud_accounts_list"));
        assert!(catalog::effective_tools(&updated).contains(&"cloud_api_call"));
        let oa = protocol::openapi_filtered("https://opslink.example", &catalog::tools(&updated), true);
        assert!(oa["paths"].get("/api/v1/client/tools/cloud_accounts_list").is_some());

        // MCP protocol error carries isError: true + unified fields
        let mcp_err = protocol::tool_result_for_test(Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "UPSTREAM_FORBIDDEN".into(),
            message: "Upstream cloudflare API returned HTTP 403".into(),
            details: json!({
                "upstream_status": 403,
                "upstream_error": "[10000] Authentication error",
                "request_id": "req-mcp-403",
            }),
        }));
        assert_eq!(mcp_err["isError"], true);
        let se = &mcp_err["structuredContent"]["error"];
        assert_eq!(se["http_status"], 403);
        assert_eq!(se["error_code"], "UPSTREAM_FORBIDDEN");
        assert_eq!(se["execution_status"], "failed");
        assert_eq!(se["upstream_status"], 403);
        assert_eq!(se["upstream_error"], "[10000] Authentication error");
        assert_eq!(se["request_id"], "req-mcp-403");
        Ok(())
    }
}
