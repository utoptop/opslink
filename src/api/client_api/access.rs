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
        Ok(Self {
            host_tags: serde_json::from_str(&tags)?,
            tools: serde_json::from_str(&row.get::<_, String>(offset + 1)?)?,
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
        self.tools.sort();
        self.tools.dedup();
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
                && scopes.iter().any(|s| s != "cloud.read" && (s != "monitor" || self.host_tags.is_empty())))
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
        assert_eq!(catalog::effective_tools(&key).len(), 3);
        assert!(!catalog::allowed(&key, "hosts_list"));
        assert!(catalog::tools(&key).iter().all(|t| t["annotations"]["readOnlyHint"] == true));
        key.access.host_tags = vec!["team-a".into()];
        key.scopes.push("monitor".into());
        key.access.validate(&[], &key.scopes, false)?;
        assert!(catalog::allowed(&key, "cloud_resources_list"));
        key.scopes.remove(0);
        assert!(!catalog::allowed(&key, "cloud_resources_list"));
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
}
