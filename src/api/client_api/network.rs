//! Diagnostics between registered peers only. No user-supplied command, URL or destination.
use super::*;
use std::time::Duration;
static PROBES: Semaphore = Semaphore::const_new(3);
// Non-login SSH shells can lack the NixOS system profile. Never search the
// caller's PATH, home, or writable working directory for a probe runtime.
const RUNTIME: &str = r#"
export PATH=/run/current-system/sw/bin:/run/wrappers/bin:/usr/bin:/bin:/usr/sbin:/sbin
py=
for p in /run/current-system/sw/bin/python3 /usr/bin/python3 /usr/local/bin/python3 /nix/store/*-python3-[0-9]*.[0-9]*.[0-9]*/bin/python3; do
  [ -x "$p" ] && [ -f "$p" ] || continue
  case "$p" in
    /nix/store/*)
      printf '%s\n' "$p" | grep -Eq '^/nix/store/[a-z0-9]{32}-python3-[0-9]+\.[0-9]+\.[0-9]+/bin/python3$' || continue
      [ "$(stat -Lc %u "$p" 2>/dev/null)" = 0 ] || continue ;;
    /usr/local/*)
      [ "$(stat -Lc %u "$p" 2>/dev/null || stat -Lf %u "$p" 2>/dev/null)" = 0 ] || continue ;;
  esac
  "$p" -I -B -S -c 'import ssl,sys; sys.exit(sys.version_info < (3,8))' >/dev/null 2>&1 || continue
  py=$p; break
done
[ -n "$py" ] || exit 127
"#;

fn failure(exit: Option<u32>, truncated: bool) -> AppError {
    let (status, code, message) = match (exit, truncated) {
        (Some(124), _) => (
            StatusCode::GATEWAY_TIMEOUT,
            "DIAGNOSTIC_TIMEOUT",
            "Network probe deadline exceeded",
        ),
        (Some(127), _) => (
            StatusCode::BAD_GATEWAY,
            "DIAGNOSTIC_RUNTIME",
            "Python 3.8+ with SSL was not found in system locations on the source host",
        ),
        (Some(126), _) => (
            StatusCode::BAD_GATEWAY,
            "DIAGNOSTIC_PERMISSION",
            "Cannot execute the diagnostic runtime on the source host",
        ),
        (_, true) => (
            StatusCode::BAD_GATEWAY,
            "DIAGNOSTIC_OUTPUT_LIMIT",
            "Network probe output exceeded 16 KiB",
        ),
        (Some(0), _) => (
            StatusCode::BAD_GATEWAY,
            "DIAGNOSTIC_RESPONSE",
            "Invalid diagnostic response from source host",
        ),
        _ => (
            StatusCode::BAD_GATEWAY,
            "DIAGNOSTIC_EXIT",
            "Network probe failed on the source host",
        ),
    };
    AppError::Structured {
        status,
        code: code.into(),
        message: message.into(),
        details: json!({"exit_code":exit,"truncated":truncated}),
    }
}

pub(super) async fn probe(st: &AppState, k: &Key, h: &str, args: &Value) -> AppResult<Value> {
    // Leave time for SSH channel cleanup before the enclosing 22 s read deadline.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(21);
    let _slot = PROBES.try_acquire().map_err(|_| limit())?;
    let target = catalog::arg(args, "target_id");
    if target == h {
        return Err(bad("target_id must differ from host_id"));
    }
    let endpoint = st
        .db
        .get_host(target.to_string())
        .await?
        .ok_or_else(|| AppError::NotFound(format!("Unknown target_id: {target}")))?;
    if !k.host(target) {
        return Err(denied());
    }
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
        return Err(bad("Invalid target_id: unsupported inventory hostname"));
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
        return Err(bad("Invalid family: conflicts with record_type"));
    }
    if !args["record_type"].is_null()
        && (op != "dns" || (args["record_type"] == "A") != (family == 4))
    {
        return Err(bad("Invalid record_type: expected dns probe and matching family"));
    }
    let command = format!(
        "{RUNTIME}exec \"$py\" -I -B -S - {op} {name} {port} {family} {count} <<'OPSLINK_PROBE'\n{}\nOPSLINK_PROBE",
        include_str!("probe.py")
    );
    let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
    if budget < Duration::from_secs(1) {
        return Err(failure(Some(124), false));
    }
    let reply = ssh
        .exec_command(&command, budget.min(Duration::from_secs(17)), 16384)
        .await
        .map_err(|e| match &e {
            AppError::Ssh(s) if s.contains("timed out") || s.contains("in time") => {
                failure(Some(124), false)
            }
            _ => e,
        })?;
    if catalog::target(st, target).await? != fingerprint {
        return Err(stale());
    }
    if reply.exit_code != Some(0) || reply.stdout_truncated {
        return Err(failure(reply.exit_code, reply.stdout_truncated));
    }
    let mut result: Value =
        serde_json::from_str(&reply.stdout).map_err(|_| failure(Some(0), false))?;
    if !result.is_object() || result["probe"] != op || !result["ok"].is_boolean() {
        return Err(failure(Some(0), false));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_runtime_detects_nixos_and_ignores_user_path() {
        let nix = "/nix/store/b27pfnr0b9d0xqjfasrh6nr0lwpfp4zl-python3-3.14.10/bin/python3";
        let src = RUNTIME
            .replace(
                "/run/current-system/sw/bin/python3 /usr/bin/python3 /usr/local/bin/python3",
                "",
            )
            .replace("/nix/store/*-python3-[0-9]*.[0-9]*.[0-9]*/bin/python3", nix)
            .replace("[ -x \"$p\" ] && [ -f \"$p\" ]", "true")
            .replace("$(stat -Lc %u \"$p\" 2>/dev/null)", "0")
            .replace("\"$p\" -I", "true -I");
        let simulate = |s: &str| {
            std::process::Command::new("/bin/sh")
                .env("PATH", "/tmp")
                .args(["-c", &format!("{s}printf '%s' \"$py\"")])
                .output()
                .unwrap()
        };
        assert_eq!(simulate(&src).stdout, nix.as_bytes());
        assert_eq!(
            simulate(&src.replace("3.14.10", "3.14.10-suspicious"))
                .status
                .code(),
            Some(127)
        );
        assert_eq!(failure(Some(127), false).code(), "DIAGNOSTIC_RUNTIME");
        assert_eq!(
            failure(Some(124), false).status_code(),
            StatusCode::GATEWAY_TIMEOUT
        );
        assert_eq!(failure(Some(0), true).code(), "DIAGNOSTIC_OUTPUT_LIMIT");
    }

    #[tokio::test]
    async fn cancelled_probe_returns_slot() {
        let slots = Semaphore::new(1);
        let work = async {
            let _slot = slots.try_acquire().unwrap();
            assert!(slots.try_acquire().is_err());
            std::future::pending::<()>().await;
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(10), work)
                .await
                .is_err()
        );
        assert_eq!(slots.available_permits(), 1);
    }
}
