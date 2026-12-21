//! Diagnostics between registered peers only. No user-supplied command, URL or destination.
use super::*;
use std::time::Duration;
static PROBES: Semaphore = Semaphore::const_new(3);
pub(super) async fn probe(st: &AppState, k: &Key, h: &str, args: &Value) -> AppResult<Value> {
    let _slot = PROBES.try_acquire().map_err(|_| limit())?;
    let target = catalog::arg(args, "target_id");
    if target == h || !k.host(target) {
        return Err(denied());
    }
    let endpoint = st
        .db
        .get_host(target.to_string())
        .await?
        .ok_or_else(denied)?;
    let name = endpoint.hostname.trim_matches(['[', ']']);
    if name.is_empty()
        || name.len() > 253
        || name.starts_with('-')
        || !(name.parse::<std::net::IpAddr>().is_ok()
            || name.split('.').all(|s| {
                !s.is_empty()
                    && s.len() <= 63
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
    {
        return Err(bad("Unsupported inventory hostname"));
    }
    let op = catalog::arg(args, "probe");
    let port = args["port"]
        .as_u64()
        .unwrap_or(if op == "http" { 80 } else { 443 });
    if !matches!(port, 80 | 443) && port != endpoint.port as u64 {
        return Err(denied());
    }
    let fingerprint = catalog::target(st, target).await?;
    let stamp = catalog::target(st, h).await?;
    let ssh = catalog::connect(st, h, &stamp).await?;
    let (kid, peer, src) = (k.id.clone(), target.to_string(), h.to_string());
    let generation = k.generation;
    let serial = k.serial;
    st.db
        .with_conn(move |c| {
            let key = current(c, &kid, generation, serial)?;
            if !key.host(&src)
                || !key.host(&peer)
                || key.generation != generation
                || !key.allows("network")
            {
                return Err(denied());
            }
            audit(
                c,
                &kid,
                &key.owner,
                "network.target",
                Some(&peer),
                "requested",
            )
        })
        .await?;
    let count = args["count"].as_u64().unwrap_or(2);
    let family = if args["family"] == "ipv6"
        || args["record_type"] == "AAAA"
        || (args["family"].is_null() && name.contains(':'))
    {
        6
    } else {
        4
    };
    if args["family"] == "ipv4" && family != 4 {
        return Err(bad("Conflicting address family"));
    }
    if !args["record_type"].is_null()
        && (op != "dns" || (args["record_type"] == "A") != (family == 4))
    {
        return Err(bad("Conflicting address family"));
    }
    let command = format!(
        "python3 -I -B - {op} {name} {port} {family} {count} <<'OPSLINK_PROBE'\n{}\nOPSLINK_PROBE",
        include_str!("probe.py")
    );
    let reply = ssh
        .exec_command(&command, Duration::from_secs(17), 16384)
        .await?;
    if catalog::target(st, target).await? != fingerprint {
        return Err(stale());
    }
    if reply.exit_code != Some(0) || reply.truncated {
        return Err(AppError::Upstream(
            "Diagnostic runtime unavailable or timeout".into(),
        ));
    }
    let mut result: Value =
        serde_json::from_str(&reply.stdout).map_err(|_| bad("Invalid diagnostic response"))?;
    if !result.is_object() {
        return Err(bad("Invalid diagnostic response"));
    }
    if op == "https" && port == 443 {
        if catalog::target(st, h).await? != stamp {
            return Err(stale());
        }
        let (id, source, peer, evidence) = (
            k.id.clone(),
            h.to_owned(),
            target.to_owned(),
            result.clone(),
        );
        st.db
            .with_conn(move |c| {
                let key = current(c, &id, generation, serial)?;
                if !key.host(&source)
                    || !key.host(&peer)
                    || !catalog::allowed(&key, "network_probe")
                {
                    return Err(denied());
                }
                // Only current keys can contribute to an explicitly enrolled read-only policy.
                if key.access.serial == serial
                    && crate::api::workspaces::failover::observe(
                        c, &id, &key.owner, &source, &peer, family, &evidence,
                    )
                    .is_err()
                {
                    tracing::warn!("Could not update DNS advisory state");
                }
                Ok(())
            })
            .await?;
    }
    result["untrusted"] = json!(true);
    result["host_id"] = json!(h);
    result["target_id"] = json!(target);
    Ok(result)
}
