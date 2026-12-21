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
                && scopes.iter().any(|s| !is_cloud_scope(s) && (s != "monitor" || self.host_tags.is_empty())))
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
    if key.generation != generation
        || (key.access.serial != serial && key.access.previous != Some(serial))
    {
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

        // 2. Unknown host_id / unknown tool / unknown cloud account_id -> 404 NOT_FOUND;
        //    unauthorized existing host_id / job_id -> 403 CLIENT_SCOPE
        assert_eq!(
            catalog::dispatch(&st, &logs_key, "nonexistent_tool", json!({}))
                .await
                .unwrap_err()
                .status_code(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            catalog::dispatch(&st, &logs_key, "host_metrics", json!({"host_id": "no-such-host"}))
                .await
                .unwrap_err()
                .status_code(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            catalog::dispatch(&st, &logs_key, "host_metrics", json!({"host_id": "h-other"}))
                .await
                .unwrap_err()
                .status_code(),
            StatusCode::FORBIDDEN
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
        let ws_key = Key {
            id: "workspace:wk-1".into(),
            workspace_proof: Some("digest-wk1".into()),
            scopes: vec!["cloud.read".into(), "cloud.write".into()],
            ..Key::default()
        };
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
}
