//! Approvals can delegate one fixed diagnostic, never the backing key or a shell.
use super::*;
pub(crate) fn grant(
    c: &Connection,
    kid: &str,
    host: &str,
    owner: Option<&str>,
) -> AppResult<(i64, String)> {
    let k = active(c, kid).map_err(|_| denied())?;
    if owner.is_some_and(|o| o != k.owner)
        || !k.host(host)
        || !k.profile.permits_tool_on_host("server_diagnose",host)
        || !catalog::allowed(&k, "server_diagnose")
    {
        return Err(denied());
    }
    let epoch = c
        .query_row(
            "SELECT epoch FROM client_ssh_grants WHERE key_id=? AND host_id=? AND locked=0",
            params![kid, host],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .ok_or(AppError::VaultLocked)?;
    Ok((k.generation, epoch))
}
pub(crate) async fn check(
    st: &AppState,
    kid: String,
    host: String,
    check: &str,
    generation: i64,
    epoch: String,
) -> AppResult<Value> {
    let (id, h, e) = (kid.clone(), host.clone(), epoch.clone());
    let mut k = st
        .db
        .with_conn(move |c| {
            if grant(c, &id, &h, None)? != (generation, e) {
                return Err(denied());
            }
            active(c, &id)
        })
        .await?;
    k.turbo_until = None;
    k.direct = false;
    // Never reuse the personal SSH pool or fall back to a Web vault.
    let mut isolated = st.clone();
    isolated.unattended = Default::default();
    let scoped = crate::security::unattended::scope(&isolated, &kid, &host).await?;
    if scoped.vault.grant.as_ref().map(|g| &g.epoch) != Some(&epoch) {
        return Err(AppError::VaultLocked);
    }
    let data = dispatch(
        &scoped,
        &k,
        "team",
        "server_diagnose",
        json!({"host_id":host,"check":check}),
    )
    .await?;
    crate::security::unattended::verify(&scoped, &kid, &host, &epoch).await?;
    Ok(
        json!({"exit_code":data["exit_code"],"stdout_bytes":data["stdout_bytes"],"stderr_bytes":data["stderr_bytes"],"truncated":data["truncated"],"untrusted":true}),
    )
}
