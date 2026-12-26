use super::*;

pub(crate) fn spawn(st: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(15)).await;
            if let Ok(work) = st.db.with_conn(due).await {
                for (actor, account, sealed) in work {
                    let st = st.clone();
                    tokio::spawn(async move {
                        let _ = run(st, actor, account, sealed).await;
                    });
                }
            }
        }
    });
}

pub(super) fn due(c: &Connection) -> AppResult<Vec<(Actor, Account, String)>> {
    expire(c)?;
    let mut q=c.prepare("SELECT ws,id,service_id,delegated FROM ws_cloud_accounts
        WHERE scheduled_at<=unixepoch() AND enabled=1 AND (expires IS NULL OR expires>unixepoch())
        AND next_sync<=unixepoch() AND coalesce(lease_until,0)<=unixepoch() AND delegated IS NOT NULL
        ORDER BY scheduled_at,id LIMIT 3")?;
    let mut rows = q.query([])?;
    let mut work = vec![];
    while let Some(r) = rows.next()? {
        let account = store::load(c, &r.get::<_, String>(0)?, &r.get::<_, String>(1)?)?;
        let actor = Actor {
            name: format!("cloud-service:{}", r.get::<_, String>(2)?),
            session: None,
            proof: None,
        };
        if store::can_sync(c, &actor, &account).is_ok() {
            work.push((actor, account, r.get(3)?))
        }
    }
    Ok(work)
}

async fn run(st: AppState, actor: Actor, account: Account, sealed: String) -> AppResult<()> {
    let credential = async {
        let vault = account.service(&st).await?;
        let raw = vault.decrypt(account.aad().as_bytes(), &sealed).await?;
        let credential: Credential =
            serde_json::from_str(&raw).map_err(|_| AppError::VaultLocked)?;
        credential.check(&account.provider, &account.region, account.expires)?;
        Ok::<Credential, AppError>(credential)
    }
    .await;
    match credential {
        Ok(value) => {
            sync(st, actor, account, value).await?;
        }
        Err(_) => {
            st.db.with_conn(move|c|{
                let tx=c.unchecked_transaction()?;
                if tx.execute("UPDATE ws_cloud_accounts SET status='locked',scheduled_at=unixepoch()+interval_secs
                    WHERE ws=? AND id=? AND version=? AND scheduled_at<=unixepoch() AND coalesce(lease_until,0)<=unixepoch()",
                    params![account.ws,account.id,account.version])?==1{
                    audit(&tx,&actor,&account.ws,"cloud.sync",&account.id,"denied")?;
                }
                tx.commit()?;Ok(())
            }).await?;
        }
    }
    Ok(())
}

fn expire(c: &Connection) -> AppResult<()> {
    let mut stmt=c.prepare_cached("SELECT ws,id FROM ws_cloud_accounts WHERE expires<=unixepoch() AND delegated IS NOT NULL LIMIT 100")?;
    let cleanup = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    if cleanup.is_empty() {
        return Ok(());
    }
    let tx = c.unchecked_transaction()?;
    for (ws, id) in cleanup {
        if tx.execute("UPDATE ws_cloud_accounts SET delegated=NULL,service_id=NULL,scheduled_at=NULL,interval_secs=0,lease=NULL,lease_until=NULL,version=version+1 WHERE ws=? AND id=? AND expires<=unixepoch() AND delegated IS NOT NULL",params![ws,id])?==1{
            super::super::records::append(&tx,"system",&ws,"cloud.expire",&id,"expired")?;
        }
    }
    tx.commit()?;
    Ok(())
}
