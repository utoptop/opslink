use super::*;
use crate::db::Database;
use changes::{Change, update_tx};

fn seed(c: &Connection) -> AppResult<()> {
    c.execute_batch("INSERT INTO users(username,role,password) VALUES('alice','admin','fixture'),('dev','viewer','fixture'),('bob','viewer','fixture');
        INSERT INTO iam_orgs(id,name) VALUES('one','same'),('two','same');
        INSERT INTO ws_spaces(id,name,kind,organization) VALUES('a','a','team','same'),('b','b','team','same'),('x','x','team','same');
        UPDATE iam_spaces SET org=CASE WHEN ws='x' THEN 'two' ELSE 'one' END;
        INSERT INTO iam_members(org,user_id,role)
        SELECT 'one',id,CASE WHEN username='alice' THEN 'owner' WHEN username='bob' THEN 'admin' ELSE 'operator' END FROM iam_users;
        INSERT INTO iam_members(org,user_id,role) SELECT 'two',id,'owner' FROM iam_users WHERE username='bob';
        INSERT INTO ws_members(ws,username,role,group_ids) VALUES('a','dev','viewer','[\"red\"]'),('b','dev','viewer','[]'),('x','dev','admin','[]');
        INSERT INTO iam_teams VALUES('one','team','deploy','[\"cloud.read\"]');
        INSERT INTO iam_team_members SELECT 'one','team',id FROM iam_users WHERE username='dev';
        INSERT INTO iam_team_spaces VALUES('one','team','a','operator');
        INSERT INTO ws_groups VALUES('a','red','dev','project','env'),('a','blue','ops','project','env');
        INSERT INTO ws_resources(ws,id,group_id,kind,name,external_id) VALUES('a','r','red','host','red','red-host'),('a','b','blue','host','blue','blue-host');")?;
    Ok(())
}

#[tokio::test]
async fn ceilings_veto_groups_expiry_and_live_revocation() {
    Database::open_in_memory()
        .unwrap()
        .with_conn(|c| {
            seed(c)?;
            assert!(evaluate(c, "x", "dev").is_err());
            assert!(
                c.execute(
                    "INSERT INTO iam_team_spaces VALUES('one','team','x','operator')",
                    []
                )
                .is_err()
            );
            let check = |ws: &str, op: &str| iam_check(c, ws, "dev", op, None).is_ok();
            assert!(check("a", "plan.create"));
            assert!(!check("b", "plan.create"));
            assert!(!check("a", "cloud.read"));
            assert!(iam_check(c, "a", "dev", "inventory.read", Some("red-host")).is_ok());
            assert!(iam_check(c, "a", "dev", "inventory.read", Some("blue-host")).is_err());
            c.execute("UPDATE iam_spaces SET paused=1 WHERE ws='a'", [])?;
            assert!(!check("a", "plan.create"));
            let mut caps = vec!["github.write".to_owned(), "inventory.read".to_owned()];
            service_caps(c, "a", &mut caps)?;
            assert_eq!(caps, ["inventory.read"]);
            c.execute("UPDATE iam_spaces SET paused=0 WHERE ws='a'", [])?;
            let dev = principal(c, "dev")?;
            c.execute(
                "UPDATE iam_members SET role='viewer' WHERE user_id=?",
                [&dev],
            )?;
            assert!(!check("a", "plan.create"));
            c.execute(
                "UPDATE iam_members SET role='operator' WHERE user_id=?",
                [&dev],
            )?;
            assert!(check("a", "plan.create"));
            c.execute("DELETE FROM iam_team_members WHERE user_id=?", [&dev])?;
            assert!(!check("a", "plan.create"));
            block(c, "a", "dev", true)?;
            assert!(!check("a", "inventory.read"));
            assert!(check("b", "inventory.read"));
            c.execute(
                "UPDATE iam_members SET expires_at=unixepoch() WHERE user_id=?",
                [&dev],
            )?;
            assert!(!check("b", "inventory.read"));
            c.execute("DELETE FROM users WHERE username='dev'", [])?;
            c.execute(
                "INSERT INTO users(username,role,password) VALUES('dev','viewer','new')",
                [],
            )?;
            assert_ne!(dev, principal(c, "dev")?);
            assert!(!check("b", "inventory.read"));
            Ok(())
        })
        .await
        .unwrap()
}

fn change(c: &Connection, name: &str, rev: i64, req: Change) -> AppResult<Value> {
    let tx = c.unchecked_transaction()?;
    let result = update_tx(&tx, "one", rev, &principal(&tx, name)?, name, req)?;
    tx.commit()?;
    Ok(result)
}
#[tokio::test]
async fn approval_binds_actor_subject_revision_and_exact_change() {
    let db = Database::open_in_memory().unwrap();
    let id = db
        .with_conn(|c| {
            seed(c)?;
            let op = Change::Unbind {
                workspace_id: "a".into(),
                team_id: "team".into(),
            };
            let first = change(c, "alice", 1, op.clone())?;
            assert_eq!(first, change(c, "alice", 1, op)?);
            let id = field(&first, "id").to_owned();
            assert!(
                change(
                    c,
                    "alice",
                    1,
                    Change::Review {
                        id: id.clone(),
                        approve: true
                    }
                )
                .is_err()
            );
            assert!(iam_check(c, "a", "dev", "plan.create", None).is_ok());
            Ok(id)
        })
        .await
        .unwrap();
    let claim = |id: String| {
        db.with_conn(move |c| change(c, "bob", 1, Change::Review { id, approve: true }))
    };
    let (a, b) = tokio::join!(claim(id.clone()), claim(id));
    assert_ne!(a.is_ok(), b.is_ok());
    db.with_conn(|c| {
        assert!(iam_check(c, "a", "dev", "plan.create", None).is_err());
        let transfer = Change::Transfer {
            username: "bob".into(),
        };
        let id = field(&change(c, "alice", 2, transfer.clone())?, "id").to_owned();
        c.execute("UPDATE iam_approvals SET change='{}' WHERE id=?", [&id])?;
        assert!(change(c, "bob", 2, Change::Review { id, approve: true }).is_err());
        let id = field(&change(c, "alice", 2, transfer.clone())?, "id").to_owned();
        c.execute(
            "UPDATE iam_approvals SET expires_at=unixepoch() WHERE id=?",
            [&id],
        )?;
        assert!(change(c, "bob", 2, Change::Review { id, approve: true }).is_err());
        let id = field(&change(c, "alice", 2, transfer)?, "id").to_owned();
        change(c, "bob", 2, Change::Review { id, approve: true })?;
        assert_eq!(membership(c, "one", &principal(c, "bob")?)?.role, "owner");
        assert!(
            c.execute("DELETE FROM users WHERE username='bob'", [])
                .is_err()
        );
        assert!(c.execute("DELETE FROM iam_events", []).is_err());
        Ok(())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn v31_same_label_and_custom_developer_never_gain_access() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.db");
    let db = Database::open_at_version(&path, 31).unwrap();
    db.with_conn(|c|{
        c.execute_batch("INSERT INTO users(username,role,password) VALUES('alice','admin','fixture'),('dev','viewer','fixture');
        INSERT INTO ws_spaces(id,name,kind,organization) VALUES('a','a','team','same'),('b','b','team','same');
        INSERT INTO ws_roles VALUES('a','developer','[\"inventory.read\"]');
        INSERT INTO ws_members(ws,username,role) VALUES('a','alice','owner'),('a','dev','developer'),('b','dev','viewer');")?;
        Ok(())
    }).await.unwrap();
    drop(db);
    Database::open(&path)
        .unwrap()
        .with_conn(|c| {
            assert_eq!(permissions(c, "a", "developer")?, ["inventory.read"]);
            assert!(!managed(c, "a")?);
            let tx = c.unchecked_transaction()?;
            update_tx(
                &tx,
                "legacy-a",
                1,
                &principal(&tx, "alice")?,
                "alice",
                Change::Adopt,
            )?;
            tx.commit()?;
            assert!(managed(c, "a")?);
            assert!(!managed(c, "b")?);
            assert_eq!(
                evaluate(c, "a", "dev")?.access.permissions,
                ["inventory.read"]
            );
            Ok(())
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn reviewer_cannot_grant_themselves_a_team_or_reopen_bootstrap() {
    Database::open_in_memory()
        .unwrap()
        .with_conn(|c| {
            seed(c)?;
            let bob = principal(c, "bob")?;
            let op = Change::Team {
                team_id: Some("team".into()),
                name: "deploy".into(),
                user_ids: vec![bob.clone(), principal(c, "dev")?],
                denies: vec![],
            };
            let pending = change(c, "alice", 1, op)?;
            let approval = Change::Review {
                id: field(&pending, "id").into(),
                approve: true,
            };
            assert!(change(c, "bob", 1, approval).is_err());
            assert!(evaluate(c, "a", "bob").is_err());
            change(
                c,
                "alice",
                1,
                Change::Remove {
                    username: "bob".into(),
                },
            )?;
            assert!(
                change(
                    c,
                    "alice",
                    2,
                    Change::Role {
                        name: "staff".into(),
                        permissions: vec!["inventory.read".into()]
                    }
                )
                .is_err()
            );
            assert!(
                change(
                    c,
                    "alice",
                    2,
                    Change::Invite {
                        username: "bob".into(),
                        role: "admin".into()
                    }
                )?["token"]
                    .is_string()
            );
            Ok(())
        })
        .await
        .unwrap();
}
