//! Revalidate after slow Compose discovery, archive downloads or SSH handshakes.
//! A saved job id never acts as authorization by itself.
use super::*;

pub(in crate::api) async fn verify(
    st: &AppState,
    request: &str,
    actor: &str,
    host: &str,
    tool: &'static str,
    epoch: &str,
) -> AppResult<()> {
    if st.vault.epoch().await.as_deref() != Some(epoch) {
        return Err(AppError::VaultLocked);
    }
    let stamp = catalog::target(st, host).await?;
    let (request, actor, target, at) = (
        request.to_owned(),
        actor.to_owned(),
        host.to_owned(),
        epoch.to_owned(),
    );
    let kid=st.db.with_conn(move|c|{
        let (kid,mode,svc,generation):(String,String,bool,i64)=c.query_row(
            "SELECT key_id,mode,svc,generation FROM client_requests WHERE id=? AND host_id=? AND tool=?
              AND status='running' AND phase IS NULL AND stamp=?",
            params![request,target,tool,stamp],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))
        ).optional()?.ok_or_else(stale)?;
        let serial=c.query_row("SELECT serial FROM client_admissions WHERE task_id=?",[&request],|r|r.get::<_,i64>(0)).optional()?.unwrap_or(0);
        crate::api::control::allow_write(c, &kid)?;
        let key=current(c,&kid,generation,serial)?;
        if key.owner!=actor || key.generation!=generation || !key.host(&target)
            || !key.profile.permits_tool_on_host(tool,&target)
            || !catalog::allowed(&key,tool) || at.starts_with("svc-")!=svc {return Err(denied())}
        match mode.as_str() {
            "direct" if key.direct || key.profile.has_profile => (),
            "approval" if !key.direct || key.profile.has_profile => (),
            "turbo" if key.turbo_until.is_some() && key.turbo_epoch.as_ref() == Some(&at) => (),
            _ => return Err(denied()),
        }
        Ok(kid)
    }).await?;
    if matches!(tool, "compose_action" | "postgres_action") {
        crate::security::unattended::verify(st, &kid, host, epoch).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn slow_preflight_cannot_outlive_authorization() -> AppResult<()> {
        let db = Database::open_in_memory()?;
        let st = AppState::new(crate::config::Config::from_env(), db.clone());
        st.vault
            .setup(&db, zeroize::Zeroizing::new("local-fixture-pass".into()))
            .await?;
        let epoch = st.vault.epoch().await.unwrap();
        db.with_conn(|c|{
            c.execute_batch(r#"INSERT INTO users(username,role,password) VALUES('owner','admin','');
              INSERT INTO hosts(id,name,hostname,port,username,auth_type,created_at,updated_at)
              VALUES('h','test','127.0.0.1',0,'test','password','','');
              INSERT INTO known_hosts VALUES('127.0.0.1',0,'ssh-ed25519','pin','','');
              INSERT INTO client_keys(id,owner,name,digest,hint,scopes,expires,direct) VALUES('key','owner','test','test','test','["compose"]',unixepoch()+60,1);
              INSERT INTO client_targets VALUES('key','h');"#)?;
            Ok(())
        }).await?;
        let stamp = catalog::target(&st, "h").await?;
        db.with_conn(move|c|{
            c.execute("INSERT INTO client_requests(id,key_id,request_id,host_id,tool,digest,stamp,payload,status,mode)
                VALUES('id','key','request','h','compose_action','test',?,'','running','direct')",[stamp])?;
            Ok(())
        }).await?;
        let check = || verify(&st, "id", "owner", "h", "compose_action", &epoch);
        check().await?;
        for sql in [
            "UPDATE client_keys SET generation=1",
            "UPDATE client_keys SET scopes='[]'",
            "UPDATE client_keys SET direct=0",
            "UPDATE client_keys SET expires=unixepoch()-1",
            "UPDATE client_keys SET revoked=unixepoch()",
            "DELETE FROM client_targets",
            "UPDATE users SET disabled=1",
            "DELETE FROM users",
        ] {
            db.with_conn(move |c| {
                c.execute_batch("SAVEPOINT revoke_auth")?;
                c.execute(sql, [])?;
                Ok(())
            })
            .await?;
            assert!(check().await.is_err(), "{sql}");
            db.with_conn(|c| {
                c.execute_batch("ROLLBACK TO revoke_auth; RELEASE revoke_auth")?;
                Ok(())
            })
            .await?;
            check().await?;
        }
        Ok(())
    }
}
