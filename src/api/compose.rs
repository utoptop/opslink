use crate::{
    error::{AppError, AppResult},
    security::auth::UnlockedAuth,
    sftp::{read_text_file, write_text_file},
    ssh::ManagedSshSession,
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, State},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Request {
    action: String,
    project: String,
    revision: String,
    content: String,
    confirm: String,
}
fn quote(v: &str) -> String {
    format!("'{}'", v.replace('\'', "'\\''"))
}
fn bad(msg: &str) -> AppError {
    AppError::BadRequest(msg.into())
}
async fn run(ssh: &ManagedSshSession, cmd: &str) -> AppResult<String> {
    let out = ssh
        .exec_command(cmd, Duration::from_secs(240), 256 * 1024)
        .await?;
    if out.exit_code != Some(0) {
        return Err(AppError::Ssh(format!(
            "Compose · {}",
            crate::ai::redactor::redact_sensitive(&crate::ssh::plain(&out.stderr))
                .chars()
                .take(1200)
                .collect::<String>()
        )));
    }
    Ok(out.stdout)
}
// Capture immutable, local digest references before a pull. A missing digest makes rollback unavailable.
async fn versions(ssh: &ManagedSshSession, dc: &str) -> AppResult<String> {
    let query = format!(
        r#"set -eu
ids=$({dc} ps -aq)
test -n "$ids"
for id in $ids; do
  svc=$(docker inspect --format '{{{{ index .Config.Labels "com.docker.compose.service" }}}}' "$id")
  img=$(docker inspect --format '{{{{.Image}}}}' "$id")
  ref=$(docker image inspect --format '{{{{if .RepoDigests}}}}{{{{index .RepoDigests 0}}}}{{{{end}}}}' "$img")
  printf '%s %s\n' "$svc" "$ref"
done"#
    );
    let rows = run(ssh, &query).await?;
    let mut map = serde_json::Map::new();
    for row in rows.lines() {
        let (svc, image) = row
            .split_once(' ')
            .ok_or_else(|| bad("No local image digest"))?;
        let (_, digest) = image
            .rsplit_once("@sha256:")
            .ok_or_else(|| bad("Image has no registry digest"))?;
        if digest.len() != 64
            || !digest.bytes().all(|b| b.is_ascii_hexdigit())
            || !image
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/.:@_-".contains(&b))
            || !svc
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(bad("Invalid Compose reference"));
        }
        let entry = json!({"image":image});
        if map
            .insert(svc.to_owned(), entry.clone())
            .is_some_and(|prev| prev != entry)
        {
            return Err(bad("Multiple versions per service"));
        }
    }
    let names = run(ssh, &format!("{dc} config --services")).await?;
    if map.is_empty()
        || map.len() != names.lines().count()
        || !names.lines().all(|n| map.contains_key(n))
    {
        return Err(bad("Incomplete service snapshot"));
    }
    Ok(json!({"services":map}).to_string())
}
const DISCOVER: &str = "docker compose ls --all --format json";

/// Derive all -f arguments from the host, never from an API caller.
fn existing<'a>(list: &'a [Value], name: &str) -> AppResult<(Vec<&'a str>, String, String)> {
    let mut matches = list.iter().filter(|v| v["Name"] == name);
    let project = matches.next().ok_or_else(|| bad("Unknown project"))?;
    if matches.next().is_some() {
        return Err(bad("Ambiguous project"));
    }
    let files = project["ConfigFiles"]
        .as_str()
        .ok_or_else(|| bad("No compose path"))?
        .split(',')
        .filter(|f| *f != "-")
        .collect::<Vec<_>>();
    if files.is_empty()
        || files.iter().any(|f| {
            !f.starts_with('/')
                || f.chars().any(char::is_control)
                || !(f.ends_with(".yml") || f.ends_with(".yaml"))
        })
    {
        return Err(bad("Expected absolute YAML paths"));
    }
    let base = format!("docker compose -p {}", quote(name));
    let paths = files
        .iter()
        .map(|f| format!("-f {}", quote(f)))
        .collect::<Vec<_>>()
        .join(" ");
    let dc = format!("{base} {paths}");
    Ok((files, base, dc))
}

fn client_options(project: &str, action: &str) -> AppResult<()> {
    if project.len() > 128
        || !project
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !project
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        || !matches!(
            action,
            "start" | "stop" | "restart" | "pull" | "update" | "restore-images"
        )
    {
        return Err(bad("Invalid project or unsupported Compose operation"));
    }
    Ok(())
}

/// A key is authorized separately by client_api. Bind its work to the vault
/// generation and SSH identity again after any slow read-only preflight.
struct ClientGuard<'a> {
    request: &'a str,
    owner: &'a str,
    epoch: &'a str,
    target: (String, String),
}

impl ClientGuard<'_> {
    async fn verify(&self, st: &AppState, id: &str, ssh: &ManagedSshSession) -> AppResult<()> {
        if self.target.1 != ssh.fingerprint
            || super::projects::target(&st.db, id).await? != self.target
        {
            return Err(AppError::Conflict("Compose target changed".into()));
        }
        super::client_api::write_guard::verify(
            st,
            self.request,
            self.owner,
            id,
            "compose_action",
            self.epoch,
        )
        .await
    }
}

// Compose v2 has emitted both JSON arrays and one JSON object per line.
// Never claim success on a missing, ambiguous or truncated container list.
type Containers = std::collections::BTreeMap<String, (String, String)>;
fn compose_states(text: &str) -> AppResult<Containers> {
    let invalid = || AppError::Ssh("Cannot verify Compose container states".into());
    let rows: Vec<Value> = if text.trim_start().starts_with('[') {
        serde_json::from_str(text).map_err(|_| invalid())?
    } else {
        text.lines()
            .filter(|s| !s.trim().is_empty())
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()
            .map_err(|_| invalid())?
    };
    let mut states = Containers::new();
    for row in rows {
        let name = row["Name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid)?;
        let state = row["State"].as_str().ok_or_else(invalid)?;
        let health = row["Health"].as_str().unwrap_or("");
        if states
            .insert(name.to_owned(), (state.to_owned(), health.to_owned()))
            .is_some()
        {
            return Err(invalid());
        }
    }
    if states.is_empty() {
        return Err(invalid());
    }
    Ok(states)
}
fn verified(before: &Containers, after: &Containers, action: &str) -> bool {
    !before.is_empty()
        && before.keys().eq(after.keys())
        && after.values().all(|(state, health)| match action {
            "stop" => matches!(state.as_str(), "created" | "exited"),
            "start" | "restart" => state == "running" && matches!(health.as_str(), "" | "healthy"),
            _ => false,
        })
}
async fn states(ssh: &ManagedSshSession, dc: &str) -> AppResult<Containers> {
    let out = ssh
        .exec_command(
            &format!("{dc} ps --all --format json"),
            Duration::from_secs(12),
            256 * 1024,
        )
        .await?;
    if out.exit_code != Some(0) || out.stdout_truncated {
        return Err(AppError::Ssh("Incomplete Compose state".into()));
    }
    compose_states(&out.stdout)
}

async fn lifecycle(
    st: &AppState,
    id: &str,
    ssh: &ManagedSshSession,
    dc: &str,
    action: &str,
    client: Option<&ClientGuard<'_>>,
) -> AppResult<String> {
    let key = format!("compose:{id}:{}:{}", ssh.fingerprint, dc);
    let cmd = match action {
        "restore-images" => {
            let snapshot = st
                .db
                .with_conn(move |c| {
                    use rusqlite::OptionalExtension;
                    c.query_row("SELECT value FROM settings WHERE key=?", [key], |r| {
                        r.get::<_, String>(0)
                    })
                    .optional()?
                    .ok_or_else(|| bad("No complete registry digest snapshot available"))
                })
                .await?;
            let saved: Value = serde_json::from_str(&snapshot)?;
            let services = saved["services"]
                .as_object()
                .ok_or_else(|| bad("Invalid snapshot"))?;
            let names = run(ssh, &format!("{dc} config --services")).await?;
            if services.is_empty()
                || names.lines().count() != services.len()
                || !names.lines().all(|n| services.contains_key(n))
            {
                return Err(bad("Services have changed"));
            }
            for entry in services.values() {
                let image = quote(
                    entry["image"]
                        .as_str()
                        .ok_or_else(|| bad("Missing digest"))?,
                );
                run(ssh, &format!("docker image inspect {image} >/dev/null")).await?;
            }
            format!(
                "printf %s {} | {dc} -f - up -d --pull never --no-build --wait --wait-timeout 90",
                quote(&snapshot)
            )
        }
        "up" | "update" => {
            let captured = versions(ssh, dc).await.ok();
            if let Some(guard) = client {
                guard.verify(st, id, ssh).await?;
            }
            st.db
                .with_conn(move |c| {
                    if let Some(v) = captured {
                        c.execute(
                            "INSERT OR REPLACE INTO settings VALUES(?,?)",
                            rusqlite::params![key, v],
                        )?;
                    } else {
                        c.execute("DELETE FROM settings WHERE key=?", [key])?;
                    }
                    Ok(())
                })
                .await?;
            if action == "update"
                && let Some(guard) = client
            {
                guard.verify(st, id, ssh).await?;
                run(ssh, &format!("{dc} config --quiet && {dc} pull")).await?;
                format!("{dc} up -d --wait --wait-timeout 90")
            } else if action == "update" {
                format!("{dc} config --quiet && {dc} pull && {dc} up -d --wait --wait-timeout 90")
            } else {
                format!("{dc} config --quiet && {dc} up -d --wait --wait-timeout 90")
            }
        }
        "start" | "stop" | "restart" | "pull" => format!("{dc} {action}"),
        _ => return Err(bad("Unsupported Compose operation")),
    };
    let before = if matches!(action, "start" | "stop" | "restart") {
        Some(states(ssh, dc).await?)
    } else {
        None
    };
    if let Some(guard) = client {
        guard.verify(st, id, ssh).await?;
    }
    let output = run(ssh, &cmd).await?;
    if let Some(before) = before {
        for attempt in 0..4 {
            if attempt != 0 {
                tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
            }
            if let Some(guard) = client {
                guard.verify(st, id, ssh).await.map_err(|_| {
                    AppError::Ssh("Authorization changed during Compose verification".into())
                })?;
            }
            let after = states(ssh, dc).await?;
            if verified(&before, &after, action) {
                return Ok(output);
            }
            if !after
                .values()
                .any(|(state, health)| health == "starting" || state == "restarting")
            {
                break;
            }
        }
        return Err(AppError::Ssh(
            "Compose state not confirmed. Verify before retrying.".into(),
        ));
    }
    Ok(output)
}

/// This path never accepts YAML, arbitrary subcommands, environment variables,
/// filesystem paths or browser credentials from the calling tool.
pub(super) async fn client_action(
    st: &AppState,
    owner: &str,
    host: &str,
    project: &str,
    action: &str,
    epoch: &str,
    request: &str,
) -> AppResult<Value> {
    client_options(project, action)?;
    if st.vault.epoch().await.as_deref() != Some(epoch) {
        return Err(AppError::VaultLocked);
    }
    let _lock = st.jobs.compose_lock(host)?;
    let guard = ClientGuard {
        request,
        owner,
        epoch,
        target: super::projects::target(&st.db, host).await?,
    };
    let job = super::ops::start(
        st,
        format!("compose.{action}"),
        format!("{host} · {project}"),
        owner.to_owned(),
    )
    .await?;
    let dedicated = crate::ssh::SshPool::strict();
    let operation = async {
        let ssh = dedicated.get_or_connect(host, &st.db, &st.vault).await?;
        guard.verify(st, host, &ssh).await?;
        let list: Vec<Value> = serde_json::from_str(&run(&ssh, DISCOVER).await?)?;
        let (_, _, dc) = existing(&list, project)?;
        lifecycle(st, host, &ssh, &dc, action, Some(&guard)).await?;
        Ok::<_, AppError>(())
    };
    let result = tokio::time::timeout(Duration::from_secs(300), operation)
        .await
        .unwrap_or_else(|_| {
            Err(AppError::Ssh(
                "Compose timeout. Verify the project status.".into(),
            ))
        });
    dedicated.disconnect_all().await;
    if matches!(result, Err(AppError::Ssh(_))) {
        st.db.with_conn(move|c|{
            c.execute("UPDATE jobs SET finished=unixepoch(),status='unknown',report='Check Compose status before retrying' WHERE id=? AND status='running'",[job])?;
            Ok(())
        }).await?;
    } else {
        super::ops::finish(
            st,
            job,
            result.is_ok(),
            result
                .as_ref()
                .err()
                .map(|e| e.code().to_owned())
                .unwrap_or_default(),
        )
        .await?;
    }
    result?;
    // CLI output can contain credentials, environment interpolation and file paths.
    Ok(
        json!({"job_id":job,"project":project,"action":action,"exit_code":0,"verified":action!="pull"}),
    )
}

pub async fn manage(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<Request>,
) -> AppResult<Json<Value>> {
    let ssh = st.ssh_pool.get_or_connect(&id, &st.db, &st.vault).await?;
    let list: Vec<Value> = serde_json::from_str(&run(&ssh, DISCOVER).await?)?;
    if req.action == "list" {
        return Ok(Json(json!(list)));
    }
    let (files, base, dc) = existing(&list, &req.project)?;
    let file = files[0];
    match req.action.as_str() {
        "topology" | "registry" => return topology(&ssh, &dc, req.action == "registry").await,
        "ps" | "logs" | "validate" => {
            let args = match req.action.as_str() {
                "ps" => "ps --all",
                "logs" => "logs --no-color --tail 80",
                _ => "config --quiet",
            };
            return Ok(Json(
                json!({"output":run(&ssh,&format!("{dc} {args}")).await?}),
            ));
        }
        "read" | "save" | "rollback" if files.len() != 1 => {
            return Err(bad("Edit single-file projects only"));
        }
        "read" => {
            let data = read_text_file(&ssh, file, 256 * 1024).await?;
            return Ok(Json(
                json!({"content":data.content,"revision":blake3::hash(data.content.as_bytes()).to_hex().to_string()}),
            ));
        }
        "start" | "stop" | "restart" | "pull" | "update" | "save" | "rollback" | "up"
        | "restore-images" => {}
        _ => return Err(bad("Unknown action")),
    }
    if req.confirm != req.project || req.project.is_empty() {
        return Err(bad("Confirm project name"));
    }
    let job = super::ops::start(
        &st,
        format!("compose.{}", req.action),
        format!("{id} · {}", req.project),
        auth.session.identity.username.clone(),
    )
    .await?;
    let path = file.to_owned();
    let result = tokio::spawn(async move {
        let dedicated=crate::ssh::SshPool::new();
        let res = async {
            let _guard = st.jobs.compose_lock(&id)?;
            if !auth.session.identity.unlocked(&st).await {
                return Err(AppError::VaultLocked);
            }
            let ssh=dedicated.get_or_connect(&id,&st.db,&st.vault).await?;
            if matches!(req.action.as_str(), "save" | "rollback") {
                let original = read_text_file(&ssh, &path, 256 * 1024).await?;
                if blake3::hash(original.content.as_bytes()).to_hex().as_str() != req.revision {
                    return Err(AppError::Conflict(
                        "File changed. Reload before saving".into(),
                    ));
                }
                let backup = format!("{path}.opslink.bak");
                let content = if req.action == "rollback" {
                    read_text_file(&ssh, &backup, 256 * 1024).await?.content
                } else {
                    req.content
                };
                if content.trim().is_empty() || content.len() > 256 * 1024 {
                    return Err(bad("Nonempty YAML up to 256 KiB required"));
                }
                let temp = format!("{path}.{}.yaml", uuid::Uuid::new_v4());
                let (f, t, b) = (quote(&path), quote(&temp), quote(&backup));
                run(
                    &ssh,
                    &format!("set -eu; test -f {f}; test ! -L {f}; test ! -L {b}; test ! -d {b}; umask 077; set -C; : > {t}"),
                )
                .await?;
                let write = async {
                    write_text_file(&ssh, &temp, &content).await?;
                    run(&ssh, &format!("{base} -f {t} config --quiet")).await?;
                    if read_text_file(&ssh, &path, 256 * 1024).await?.content != original.content {
                        return Err(AppError::Conflict("File changed externally".into()));
                    }
                    run(
                        &ssh,
                        &format!("set -eu; cp -p {f} {t}.bak; chmod --reference={f} {t}; mv -f {t}.bak {b}; mv -f {t} {f}"),
                    )
                    .await?;
                    Ok::<_, AppError>("YAML ✓ · config saved · deploy separately".to_owned())
                }
                .await;
                if write.is_err() {
                    let _ = run(&ssh, &format!("rm -f {t} {t}.bak")).await;
                }
                write
            } else {
                lifecycle(&st,&id,&ssh,&dc,&req.action,None).await
            }
        }
        .await;
        dedicated.disconnect_all().await;
        super::ops::finish(
            &st,
            job,
            res.is_ok(),
            res.as_ref()
                .err()
                .map(|e| e.code().to_owned())
                .unwrap_or_default(),
        )
        .await?;
        res
    })
    .await
    .map_err(|_| AppError::Internal("Compose worker".into()))??;
    Ok(Json(json!({"output":result})))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_jobs_are_serialized_per_host() {
        let jobs = super::super::ops::Jobs::default();
        let one = jobs.compose_lock("host1").unwrap();
        assert!(jobs.compose_lock("host1").is_err());
        let _two = jobs.compose_lock("host2").unwrap();
        drop(one);
        let _one = jobs.compose_lock("host1").unwrap();
    }

    #[test]
    fn verify_compose_lifecycle_requires_every_container() {
        let a=compose_states(r#"[{"Name":"api","State":"running"},{"Name":"db","State":"running","Health":"healthy"}]"#).unwrap();
        let b = compose_states(
            r#"{"Name":"api","State":"exited"}
{"Name":"db","State":"exited"}"#,
        )
        .unwrap();
        assert!(verified(&a, &b, "stop"));
        assert!(verified(&b, &a, "start"));
        assert!(verified(&a, &a, "restart"));
        assert!(!verified(&a, &b, "restart"));
        let mut unhealthy = a.clone();
        unhealthy.get_mut("api").unwrap().1 = "unhealthy".into();
        assert!(!verified(&a, &unhealthy, "restart"));
        unhealthy.remove("api");
        assert!(!verified(&a, &unhealthy, "start"));
        for invalid in [
            "[]",
            "",
            r#"{"State":"running"}"#,
            r#"[{"Name":"db","State":"running"},{"Name":"db","State":"running"}]"#,
        ] {
            assert!(compose_states(invalid).is_err());
        }
    }
    #[test]
    fn client_operations_are_fixed_and_require_a_valid_project_name() {
        for action in [
            "start",
            "stop",
            "restart",
            "pull",
            "update",
            "restore-images",
        ] {
            assert!(client_options("ops_test-1", action).is_ok());
        }
        for action in [
            "save",
            "logs",
            "up",
            "rollback",
            "read",
            "restart --other",
            "stop; echo test",
        ] {
            assert!(client_options("app", action).is_err());
        }
        for project in ["", "APP", "a b", "--help", "x\ny", "/data/project"] {
            assert!(client_options(project, "start").is_err());
        }
    }

    #[test]
    fn config_paths_are_derived_from_the_exact_discovered_project() {
        let list =
            [json!({"Name":"app","ConfigFiles":"/srv/o'neil/compose.yml,/srv/app/base.yaml,-"})];
        let (files, _, command) = existing(&list, "app").unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(
            command,
            format!(
                "docker compose -p 'app' -f {} -f '/srv/app/base.yaml'",
                quote(files[0])
            )
        );
        assert!(existing(&list, "ap").is_err());
        assert!(existing(&[list[0].clone(), list[0].clone()], "app").is_err());
        for files in [
            "-",
            "compose.yaml",
            "/path/file.env",
            "/a\nb.yml",
            "/one.yml,two.yml",
        ] {
            assert!(existing(&[json!({"Name":"app","ConfigFiles":files})], "app").is_err());
        }
    }

    #[test]
    fn path_quote() {
        assert_eq!(super::quote("/a'b.yml"), "'/a'\\''b.yml'");
    }
}

async fn topology(ssh: &ManagedSshSession, dc: &str, registry: bool) -> AppResult<Json<Value>> {
    // Allowlist only service relations and public image metadata. Never relay the resolved config.
    let raw = run(ssh, &format!("{dc} config --format json"))
        .await
        .map_err(|_| bad("Compose config unavailable"))?;
    let parsed: Value =
        serde_json::from_str(&raw).map_err(|_| bad("Invalid Compose configuration"))?;
    let services = parsed["services"]
        .as_object()
        .ok_or_else(|| bad("Missing services"))?;
    let mut rows = Vec::new();
    for (name, svc) in services {
        let deps = svc["depends_on"]
            .as_object()
            .map(|m| m.keys().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        let networks = svc["networks"]
            .as_object()
            .map(|m| m.keys().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        let image = svc["image"].as_str().unwrap_or_default();
        let mut update = "unknown";
        let mut local = String::new();
        let mut remote = String::new();
        if !image.starts_with('-')
            && !image.is_empty()
            && image.len() < 400
            && image
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-/:@".contains(&b))
        {
            let image_arg = quote(image);
            let local_cmd = format!(
                "docker image inspect --format '{{{{range .RepoDigests}}}}{{{{println .}}}}{{{{end}}}}' {image_arg}"
            );
            let raw = run(ssh, &local_cmd).await.unwrap_or_default();
            let digests = raw
                .lines()
                .filter_map(|s| s.split_once('@').map(|v| v.1))
                .collect::<Vec<_>>();
            local = digests.first().copied().unwrap_or("").to_owned();
            if image.contains("@sha256:") {
                update = "pinned"
            } else if registry
                && let Ok(out) = ssh
                    .exec_command(
                        &format!("docker buildx imagetools inspect {image_arg}"),
                        Duration::from_secs(12),
                        65536,
                    )
                    .await
                && out.exit_code == Some(0)
            {
                remote = out
                    .stdout
                    .lines()
                    .find_map(|l| l.strip_prefix("Digest:"))
                    .map(str::trim)
                    .unwrap_or("")
                    .to_owned();
                if remote.starts_with("sha256:") && !local.is_empty() {
                    update = if digests.contains(&remote.as_str()) {
                        "current"
                    } else {
                        "changed"
                    }
                }
            }
        }
        rows.push(json!({"name":name,"depends":deps,"networks":networks,"image":image,"local":local,"remote":remote,"status":update}));
    }
    Ok(Json(json!({"services":rows})))
}
