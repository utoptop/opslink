use super::*;
use crate::{
    config::Config,
    db::Database,
    security::{auth::AuthSession, identity::Identity},
};

fn edit(c: &Connection, kind: &str, value: Value) -> AppResult<String> {
    let result = write(c, kind, serde_json::from_value(value)?, "fixture")?;
    Ok(result["id"].as_str().unwrap().to_string())
}

#[tokio::test]
async fn project_versions_and_environment_membership_are_enforced() -> AppResult<()> {
    Database::open_in_memory()?
        .with_conn(|c| {
            assert!(edit(c, "jobs", json!({"name":"unknown"})).is_err());
            assert!(edit(c, "projects", json!({"name":" " })).is_err());
            assert!(
                edit(
                    c,
                    "projects",
                    json!({"name":"project","description":"a".repeat(501)})
                )
                .is_err()
            );
            let p = edit(
                c,
                "projects",
                json!({"name":" Project ","description":"demo"}),
            )?;
            assert!(edit(c, "projects", json!({"name":"PROJECT"})).is_err());
            let catalog = data(c)?;
            assert_eq!(catalog["projects"][0]["name"], "Project");
            assert_eq!(catalog["projects"][0]["version"], 1);
            let production = &catalog["environments"][0];
            assert_eq!(production["name"], "production");
            assert_eq!(production["project_id"], p);
            let change = json!({"id":p,"version":1,"name":"Renamed"});
            assert_eq!(edit(c, "projects", change.clone())?, p);
            assert!(edit(c, "projects", change).is_err());
            assert_eq!(data(c)?["projects"][0]["version"], 2);
            assert!(
                edit(
                    c,
                    "environments",
                    json!({"project_id":"missing","name":"qa"})
                )
                .is_err()
            );
            let second = edit(c, "projects", json!({"name":"Other"}))?;
            let qa = edit(c, "environments", json!({"project_id":p,"name":"qa"}))?;
            assert!(edit(c, "environments", json!({"project_id":p,"name":"QA"})).is_err());
            assert!(
                edit(
                    c,
                    "environments",
                    json!({"id":qa,"version":1,"project_id":second,"name":"stage"})
                )
                .is_err()
            );
            let update = json!({"id":qa,"version":1,"project_id":p,"name":"stage"});
            assert_eq!(edit(c, "environments", update.clone())?, qa);
            assert!(edit(c, "environments", update).is_err());
            assert!(c.execute("DELETE FROM projects WHERE id=?", [p]).is_err());
            Ok(())
        })
        .await
}

#[tokio::test]
async fn services_are_bound_to_one_source_and_reject_stale_changes() -> AppResult<()> {
    let db = Database::open_in_memory()?;
    let (environment,id)=db.with_conn(|c| {
        c.execute_batch("INSERT INTO hosts(id,name,hostname,username,auth_type,created_at,updated_at)
            VALUES ('h','test','localhost','ops','password','0','0');
            INSERT INTO project_keys(id,label,kind,ciphertext) VALUES ('gh','deploy','github','cipher-fixture'),('cf','dns','cloudflare','unused')")?;
        let p=edit(c,"projects",json!({"name":"Deployment"}))?;
        let env=edit(c,"environments",json!({"name":"stage","project_id":p}))?;
        let mut record=json!({"environment_id":env,"name":"web","host_id":"h","repo":"owner/demo",
            "git_ref":"main","action":"compose","manifest":"compose.yaml","key_id":"gh"});
        for (field,bad) in [("key_id","cf"),("key_id","missing"),("host_id","missing"),
            ("environment_id","missing"),("repo","../repo"),("manifest","../compose.yml")] {
            let mut invalid=record.clone();
            invalid[field]=json!(bad);
            assert!(edit(c,"services",invalid).is_err(),"{field}");
        }
        let id=edit(c,"services",record.clone())?;
        assert!(edit(c,"services",record.clone()).is_err());
        check_service(c,Some(&id),"h","owner/demo",Some("gh"),"compose","compose.yaml")?;
        for (host,repo,key,action,path) in [
            ("other","owner/demo",Some("gh"),"compose","compose.yaml"),
            ("h","owner/other",Some("gh"),"compose","compose.yaml"),
            ("h","owner/demo",None,"compose","compose.yaml"),
            ("h","owner/demo",Some("gh"),"pull",""),
            ("h","owner/demo",Some("gh"),"compose","other.yml"),
        ] {
            assert!(check_service(c,Some(&id),host,repo,key,action,path).is_err());
        }
        c.execute("INSERT INTO project_releases(id,project,repo,git_ref,revision,action,manifest,host_id,host_stamp,fingerprint,actor,service_id,status)
            VALUES('test','web','owner/demo','main','revision','compose','compose.yaml','h','stamp','fingerprint','fixture',?,'running')",[&id])?;
        record["id"]=json!(id);
        record["version"]=json!(1);
        record["action"]=json!("pull");
        record["key_id"]=json!("");
        assert!(edit(c,"services",record.clone()).is_err());
        c.execute("UPDATE project_releases SET status='unknown'",[])?;
        assert!(edit(c,"services",record.clone()).is_err());
        c.execute("UPDATE project_releases SET status='planned'",[])?;
        assert_eq!(edit(c,"services",record.clone())?,id);
        assert!(edit(c,"services",record).is_err());
        check_service(c,Some(&id),"h","owner/demo",None,"pull","")?;
        let catalog=data(c)?;
        assert_eq!(catalog["services"][0]["version"],2);
        assert!(catalog["services"][0]["key_id"].is_null());
        assert!(!catalog.to_string().contains("cipher-fixture"));
        assert_eq!(c.query_row("SELECT count(*) FROM project_releases",[],|r|r.get::<_,i64>(0))?,0);
        Ok((env,id))
    }).await?;
    let st = AppState::new(Config::from_env(), db);
    let delete = |kind: &str, id: &str, version| {
        remove(
            State(st.clone()),
            UnlockedAuth {
                session: AuthSession {
                    token_hash: "session".into(),
                    identity: Identity {
                        username: "fixture".into(),
                        role: "admin".into(),
                        grant: None,
                    },
                },
            },
            Path((kind.to_string(), id.to_string())),
            Query(Version { version }),
        )
    };
    assert!(delete("environments", &environment, 1).await.is_err());
    assert!(delete("services", &id, 1).await.is_err());
    assert_eq!(delete("services", &id, 2).await?.0["deleted"], true);
    assert_eq!(
        delete("environments", &environment, 1).await?.0["deleted"],
        true
    );
    Ok(())
}

#[test]
fn manifest_uses_only_project_callbacks_and_read_permissions() -> AppResult<()> {
    let origin = "https://ops.example.org";
    for name in ["foo/bar", "-a", "a-", "a?b", "test#frag", " user"] {
        assert!(registration(origin, name, "state").is_err());
    }
    assert!(registration("http://ops.example.org", "", "state").is_err());
    let personal = registration(origin, "", "challenge")?;
    assert_eq!(
        personal["url"],
        "https://github.com/settings/apps/new?state=challenge"
    );
    let org = registration(origin, "team", "challenge")?;
    assert_eq!(
        org["url"],
        "https://github.com/organizations/team/settings/apps/new?state=challenge"
    );
    let app = &org["manifest"];
    assert_eq!(
        app["redirect_url"],
        format!("{origin}/api/v1/projects/github/manifest/callback")
    );
    assert_eq!(
        app["callback_urls"],
        json!([format!("{origin}/api/v1/projects/github/callback")])
    );
    assert_eq!(
        app["default_permissions"],
        json!({"contents":"read","metadata":"read","checks":"read"})
    );
    let grants = serde_json::from_value(app["default_permissions"].clone())?;
    assert!(registration_permissions(&grants));
    for (key, value) in [("checks","none"), ("contents","write"), ("issues","read"), ("actions","admin")] {
        let mut unexpected = grants.clone();
        unexpected.insert(key.into(), value.into());
        assert!(!registration_permissions(&unexpected));
    }
    assert_eq!(app["public"], false);
    assert_eq!(app["hook_attributes"]["active"], false);
    assert_eq!(
        app["hook_attributes"]["url"],
        format!("{origin}/api/v1/projects/github/webhook")
    );
    assert_eq!(app["default_events"], json!([]));
    assert!(!app.to_string().contains("/sso/"));
    Ok(())
}

#[tokio::test]
async fn manifest_state_is_session_bound_one_time_and_expires() -> AppResult<()> {
    Database::open_in_memory()?
        .with_conn(|c| {
            c.execute_batch(
                "INSERT INTO sessions(token_hash,created_at,last_seen_at,expires_at)
            VALUES ('first','0','0','3000-01-01'),('second','0','0','3000-01-01')",
            )?;
            begin_registration(c, "first", "original")?;
            begin_registration(c, "first", "replacement")?;
            let digest = c.query_row("SELECT digest FROM github_registration_flows", [], |r| {
                r.get::<_, String>(0)
            })?;
            assert_ne!(digest, "replacement");
            assert!(consume_registration(c, "first", "original").is_err());
            assert!(consume_registration(c, "second", "replacement").is_err());
            consume_registration(c, "first", "replacement")?;
            assert!(consume_registration(c, "first", "replacement").is_err());
            begin_registration(c, "first", "expired")?;
            c.execute(
                "UPDATE github_registration_flows SET expires=unixepoch()-1",
                [],
            )?;
            assert!(consume_registration(c, "first", "expired").is_err());
            begin_registration(c, "second", "logout")?;
            c.execute("DELETE FROM sessions WHERE token_hash='second'", [])?;
            assert!(consume_registration(c, "second", "logout").is_err());
            Ok(())
        })
        .await
}

#[tokio::test]
async fn registration_rechecks_admin_and_unlock_epoch_before_storing_ciphertext() -> AppResult<()> {
    Database::open_in_memory()?.with_conn(|c| {
        c.execute_batch("INSERT INTO users(username,role,password) VALUES('owner','admin','');
            INSERT INTO sessions(token_hash,created_at,last_seen_at,expires_at)
                VALUES('session','0','0','3000-01-01');
            INSERT INTO identities(token,username,grant_epoch) VALUES('session','owner','epoch')")?;
        let auth = UnlockedAuth { session: AuthSession {
            token_hash: "session".into(),
            identity: Identity { username: "owner".into(), role: "admin".into(), grant: Some("epoch".into()) },
        }};
        let store = || record_registration(c, &auth, "encrypted-fixture", "fixture");
        c.execute("UPDATE users SET role='viewer'", [])?;
        assert!(store().is_err());
        c.execute("UPDATE users SET role='admin'", [])?;
        c.execute("UPDATE identities SET grant_epoch='changed'", [])?;
        assert!(store().is_err());
        c.execute("UPDATE identities SET grant_epoch='epoch'", [])?;
        store()?;
        assert!(store().is_err());
        Ok(())
    }).await
}
