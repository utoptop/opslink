//! Isolated PostgreSQL services for project environments. All Docker actions run
//! on the approved SSH host. The application never receives database credentials
//! or backup contents.
use crate::{
    db::Database,
    error::{AppError, AppResult},
    security::auth::UnlockedAuth,
    ssh::SshPool,
    state::AppState,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    routing::{get, post},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::{sync::Semaphore, time::timeout};
use uuid::Uuid;

static WORKERS: Semaphore = Semaphore::const_new(2);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/projects/environments/{environment}/postgres",
            get(list).post(create),
        )
        .route("/projects/postgres/{id}/{action}", post(change))
        .layer(DefaultBodyLimit::max(4096))
}

fn bad(message: &str) -> AppError {
    AppError::BadRequest(message.into())
}
fn stale() -> AppError {
    AppError::Conflict("主机、指纹或服务状态已变化，请核实后刷新".into())
}

#[derive(Clone, Debug, Serialize)]
struct Service {
    id: String,
    environment_id: String,
    host_id: String,
    name: String,
    database_name: String,
    username: String,
    #[serde(skip)]
    host_stamp: String,
    fingerprint: String,
    status: String,
    actor: String,
    updated: i64,
    last_backup: Option<i64>,
    report: String,
    job: Option<i64>,
}

const SELECT: &str =
    "SELECT p.id,p.environment_id,p.host_id,p.name,p.database_name,p.username,p.host_stamp,
    p.fingerprint,p.status,p.actor,p.updated,p.last_backup,coalesce(j.report,''),j.id
    FROM postgres_services p LEFT JOIN jobs j ON j.id =
    (SELECT MAX(id) FROM jobs WHERE kind LIKE 'postgres.%' AND target=p.id)";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Service> {
    Ok(Service {
        id: r.get(0)?,
        environment_id: r.get(1)?,
        host_id: r.get(2)?,
        name: r.get(3)?,
        database_name: r.get(4)?,
        username: r.get(5)?,
        host_stamp: r.get(6)?,
        fingerprint: r.get(7)?,
        status: r.get(8)?,
        actor: r.get(9)?,
        updated: r.get(10)?,
        last_backup: r.get(11)?,
        report: r.get(12)?,
        job: r.get(13)?,
    })
}

async fn list(
    State(st): State<AppState>,
    _auth: UnlockedAuth,
    Path(environment): Path<String>,
) -> AppResult<Json<Vec<Service>>> {
    st.db
        .with_conn(move |c| {
            let mut query = c.prepare(&format!(
                "{SELECT} WHERE p.environment_id=? ORDER BY p.name LIMIT 100"
            ))?;
            let services = query
                .query_map([environment], row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Json(services))
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct New {
    host_id: String,
    name: String,
    database_name: String,
    username: String,
    fingerprint: String,
    confirm: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    environment_id: String,
    fingerprint: String,
    job: Option<i64>,
    confirm: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Create,
    Retry,
    Check,
    Start,
    Stop,
    Backup,
}
impl Action {
    fn kind(self) -> &'static str {
        match self {
            Self::Create => "postgres.create",
            Self::Retry => "postgres.retry",
            Self::Check => "postgres.check",
            Self::Start => "postgres.start",
            Self::Stop => "postgres.stop",
            Self::Backup => "postgres.backup",
        }
    }
    fn permits(self, status: &str) -> bool {
        match self {
            Self::Check => status != "pending",
            Self::Create => status == "new",
            Self::Retry => status == "missing",
            Self::Start => status == "stopped",
            Self::Stop => matches!(status, "starting" | "healthy" | "unhealthy"),
            Self::Backup => status == "healthy",
        }
    }
}

fn valid_ident(s: &str) -> bool {
    (1..=48).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !s.starts_with("pg_")
        && !matches!(s, "template0" | "template1" | "public")
}

impl Service {
    fn validate(&self) -> AppResult<()> {
        if Uuid::parse_str(&self.id).is_err()
            || !valid_ident(&self.username)
            || !valid_ident(&self.database_name)
            || self.name.is_empty()
            || self.name.chars().count() > 48
            || self.name.chars().any(char::is_control)
        {
            return Err(bad(
                "服务名限 48 字。数据库名、用户名须以小写字母开头，只使用小写字母、数字、下划线且不使用保留名称",
            ));
        }
        Ok(())
    }
}

// Unlike an expiring deployment plan, the service survives SSH password
// rotations and unrelated edits to the host label, notes or tags.
async fn target(db: &Database, id: &str) -> AppResult<(String, String)> {
    let host = db.get_host(id.to_owned()).await?.ok_or_else(stale)?;
    let key = db
        .get_known_host(host.hostname.clone(), host.port)
        .await?
        .ok_or_else(|| bad("请先连接该主机并核实 SSH 指纹"))?;
    let route = serde_json::to_vec(&(
        host.id,
        host.hostname,
        host.port,
        host.username,
        host.jump_host_id,
    ))?;
    Ok((blake3::hash(&route).to_hex().to_string(), key.fingerprint))
}

async fn create(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(environment_id): Path<String>,
    Json(req): Json<New>,
) -> AppResult<Json<Value>> {
    let (host_stamp, fingerprint) = target(&st.db, &req.host_id).await?;
    if req.fingerprint != fingerprint {
        return Err(stale());
    }
    let s = Service {
        id: Uuid::new_v4().to_string(),
        environment_id,
        host_id: req.host_id,
        name: req.name.trim().into(),
        database_name: req.database_name,
        username: req.username,
        host_stamp,
        fingerprint,
        status: "new".into(),
        actor: auth.session.identity.username.clone(),
        updated: 0,
        last_backup: None,
        report: String::new(),
        job: None,
    };
    launch(st, auth, s, Action::Create, req.confirm).await
}

async fn change(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path((id, op)): Path<(String, String)>,
    Json(req): Json<Change>,
) -> AppResult<Json<Value>> {
    let action = match op.as_str() {
        "check" => Action::Check,
        "start" => Action::Start,
        "stop" => Action::Stop,
        "backup" => Action::Backup,
        "retry" => Action::Retry,
        _ => return Err(bad("不支持该数据库操作")),
    };
    let s = st
        .db
        .with_conn(move |c| {
            c.query_row(
                &format!("{SELECT} WHERE p.id=? AND p.environment_id=?"),
                params![id, req.environment_id],
                row,
            )
            .optional()?
            .ok_or_else(stale)
        })
        .await?;
    if s.fingerprint != req.fingerprint || s.job != req.job {
        return Err(stale());
    }
    launch(st, auth, s, action, req.confirm).await
}

fn claim(
    c: &Connection,
    s: &Service,
    action: Action,
    actor: &str,
    confirm: &str,
) -> AppResult<i64> {
    if action != Action::Check && confirm != s.name {
        return Err(bad("输入完整服务名称以确认操作"));
    }
    reserve(c, s, action, actor)
}

fn reserve(c: &Connection, s: &Service, action: Action, actor: &str) -> AppResult<i64> {
    s.validate()?;
    if !action.permits(&s.status) {
        return Err(stale());
    }
    let tx = c.unchecked_transaction()?;
    if action==Action::Create {
        let n=tx.execute("INSERT INTO postgres_services(id,environment_id,host_id,name,database_name,username,host_stamp,fingerprint,status,actor)
         SELECT ?,?,?,?,?,?,?,?,'pending',? WHERE EXISTS(SELECT 1 FROM project_environments WHERE id=?)
         AND (SELECT count(*) FROM postgres_services WHERE environment_id=?)<100 ON CONFLICT(environment_id,name) DO NOTHING",
         params![s.id,s.environment_id,s.host_id,s.name,s.database_name,s.username,s.host_stamp,s.fingerprint,actor,s.environment_id,s.environment_id])?;
        if n==0{return Err(AppError::Conflict("请检查环境、服务名是否重复或数据库是否已达 100 个".into()));}
    } else if tx.execute("UPDATE postgres_services SET status='pending',actor=?,updated=unixepoch()
         WHERE id=? AND status=? AND (SELECT MAX(id) FROM jobs WHERE kind LIKE 'postgres.%' AND target=?) IS ?
         AND host_id=? AND host_stamp=? AND fingerprint=? AND environment_id=?",
         params![actor,s.id,s.status,s.id,s.job,s.host_id,s.host_stamp,s.fingerprint,s.environment_id])?!=1 {
        return Err(stale());
    }
    tx.execute(
        "INSERT INTO jobs(kind,target,actor) VALUES(?,?,?)",
        params![action.kind(), s.id, actor],
    )?;
    let job = tx.last_insert_rowid();
    tx.commit()?;
    Ok(job)
}

/// Browser confirmation and API authorization are separate admission paths.
/// No browser identity or browser password is created by the client API.
enum Principal {
    Browser {
        auth: UnlockedAuth,
        confirm: String,
    },
    Client {
        owner: String,
        epoch: String,
        request: String,
    },
}

fn active_admin(c: &Connection, owner: &str) -> AppResult<()> {
    let active: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM users WHERE username=? AND role='admin' AND disabled=0)",
        [owner],
        |r| r.get(0),
    )?;
    if !active {
        return Err(crate::security::identity::denied());
    }
    Ok(())
}

impl Principal {
    async fn verify(&self, st: &AppState, s: &Service) -> AppResult<()> {
        let (stamp, fingerprint) = target(&st.db, &s.host_id).await?;
        if stamp != s.host_stamp || fingerprint.is_empty() || fingerprint != s.fingerprint {
            return Err(stale());
        }
        let unlocked = match self {
            Self::Browser { auth, .. } => auth.session.identity.unlocked(st).await,
            Self::Client {
                owner,
                epoch,
                request,
            } => {
                super::client_api::write_guard::verify(
                    st,
                    request,
                    owner,
                    &s.host_id,
                    "postgres_action",
                    epoch,
                )
                .await?;
                true
            }
        };
        if !unlocked {
            return Err(AppError::VaultLocked);
        }
        Ok(())
    }
}

/// Called only after permission, key, host and approval checks in client_api.
/// This path cannot create, redeploy, rename, or change a service's credentials.
pub(super) async fn client_action(
    st: &AppState,
    owner: &str,
    host: &str,
    id: &str,
    action: &str,
    epoch: &str,
    request: &str,
) -> AppResult<Value> {
    let op = match action {
        "check" => Action::Check,
        "start" => Action::Start,
        "stop" => Action::Stop,
        "backup" => Action::Backup,
        _ => return Err(bad("不支持该数据库操作")),
    };
    if st.vault.epoch().await.as_deref() != Some(epoch) {
        return Err(AppError::VaultLocked);
    }
    let service = id.to_owned();
    let target = host.to_owned();
    let s = st
        .db
        .with_conn(move |c| {
            c.query_row(
                &format!("{SELECT} WHERE p.id=? AND p.host_id=?"),
                params![service, target],
                row,
            )
            .optional()?
            .ok_or_else(stale)
        })
        .await?;
    let principal = Principal::Client {
        request: request.to_owned(),
        owner: owner.to_owned(),
        epoch: epoch.to_owned(),
    };
    principal.verify(st, &s).await?;
    let job = enqueue(st.clone(), principal, s, op).await?;
    Ok(
        json!({"service_id":id,"host_id":host,"action":action,"job_id":job,"status":"running","async":true}),
    )
}

async fn launch(
    st: AppState,
    auth: UnlockedAuth,
    s: Service,
    action: Action,
    confirm: String,
) -> AppResult<Json<Value>> {
    let id = s.id.clone();
    let job = enqueue(st, Principal::Browser { auth, confirm }, s, action).await?;
    Ok(Json(json!({"id":id,"job":job})))
}

async fn enqueue(st: AppState, principal: Principal, s: Service, action: Action) -> AppResult<i64> {
    let permit = WORKERS
        .try_acquire()
        .map_err(|_| AppError::Conflict("数据库任务已满，请稍后重试".into()))?;
    // Keep the claim and the worker in one task. Disconnecting while the SQL
    // transaction commits must not strand a pending service without its worker.
    let (accepted, job_id) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _permit = permit;
        let draft = s.clone();
        let admission = st
            .db
            .with_conn(move |c| {
                let job = match &principal {
                    Principal::Browser { auth, confirm } => {
                        claim(c, &draft, action, &auth.session.identity.username, confirm)?
                    }
                    Principal::Client { owner, .. } => {
                        active_admin(c, owner)?;
                        if matches!(action, Action::Retry | Action::Create) {
                            return Err(stale());
                        }
                        reserve(c, &draft, action, owner)?
                    }
                };
                Ok((job, principal))
            })
            .await;
        let (job, principal) = match admission {
            Ok(pair) => pair,
            Err(err) => {
                let _ = accepted.send(Err(err));
                return;
            }
        };
        let _ = accepted.send(Ok(job));
        let result = timeout(
            Duration::from_secs(920),
            execute(&st, &principal, &s, action, job),
        )
        .await;
        let (status, report, ok) = match result {
            Ok(Ok(out)) => out,
            Ok(Err(AppError::Conflict(_))) => ("unknown", "主机或指纹已变化，已阻止操作", false),
            Ok(Err(AppError::VaultLocked)) => ("unknown", "凭据库已锁定，请重新检查状态", false),
            _ => ("unknown", "SSH 连接失败或操作中断，请检查主机和状态", false),
        };
        if st
            .db
            .with_conn(move |c| finish(c, job, &s.id, status, report, ok, action == Action::Backup))
            .await
            .is_err()
        {
            tracing::error!(job, "Cannot persist PostgreSQL service status");
        }
    });
    job_id.await.map_err(|_| stale())?
}

fn finish(
    c: &Connection,
    job: i64,
    id: &str,
    status: &str,
    report: &str,
    ok: bool,
    backup: bool,
) -> AppResult<()> {
    let tx = c.unchecked_transaction()?;
    if tx.execute("UPDATE jobs SET finished=unixepoch(),status=?,report=? WHERE id=? AND target=? AND status='running'",
        params![if ok{"success"}else if status=="unknown"{"unknown"}else{"failed"},report,job,id])?==1 {
        tx.execute("UPDATE postgres_services SET status=?, updated=unixepoch(),last_backup=CASE WHEN ? THEN unixepoch() ELSE last_backup END WHERE id=? AND status='pending'",
            params![status,backup&&ok,id])?;
    }
    tx.commit()?;
    Ok(())
}

pub async fn reconcile(db: &Database) -> AppResult<()> {
    db.with_conn(|c|{
        let tx=c.unchecked_transaction()?;
        tx.execute("UPDATE jobs SET finished=unixepoch(),status='failed',report='服务重启，需重新检查数据库状态' WHERE kind LIKE 'postgres.%' AND status='running'",[])?;
        tx.execute("UPDATE postgres_services SET status='unknown' WHERE status='pending'",[])?;
        tx.commit()?;
        Ok(())
    }).await
}

// Only the canonical UUID, validated SQL identifiers and internal job number
// enter the script. Never interpolate service labels or provider/API input.
fn shell(s: &Service, action: Action, job: i64) -> AppResult<String> {
    s.validate()?;
    let mut script = format!(
        "set -eu\numask 077\nid={}\nusername={}\ndb={}\njob={job}\n",
        Uuid::parse_str(&s.id).map_err(|_| stale())?,
        s.username,
        s.database_name
    );
    script.push_str(r#"
name="opslink-pg-$id"
volume="$name-data"
net="$name-private"
dir="$HOME/.opslink-postgres/$id"
label="opslink.postgres=$id"
docker info >/dev/null 2>&1 || exit 41
container() {
    cid="$(docker container inspect --format '{{.Id}}' "$name" 2>/dev/null)" || exit 42
    [ "$(docker container inspect --format '{{index .Config.Labels "opslink.postgres"}}' "$cid")" = "$id" ] || exit 43
}
"#);
    if matches!(action, Action::Create | Action::Retry) {
        script.push_str(r#"
if docker container inspect "$name" >/dev/null 2>&1; then exit 43; fi
[ ! -L "$HOME/.opslink-postgres" ] && [ ! -L "$dir" ] || exit 43
mkdir -p "$dir"
chmod 700 "$dir"
[ ! -L "$dir/password" ] || exit 43
if docker volume inspect "$volume" >/dev/null 2>&1; then
    [ "$(docker volume inspect --format '{{index .Labels "opslink.postgres"}}' "$volume")" = "$id" ] || exit 43
    [ -s "$dir/password" ] || exit 43
else
    # A surviving password with no matching volume can indicate lost data.
    # Refuse to silently initialize a fresh database in that situation.
    [ ! -e "$dir/password" ] || exit 43
    secret="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
    [ "${#secret}" = 64 ] || exit 44
    printf '%s\n' "$secret" >"$dir/password"
    unset secret
    docker volume create --label "$label" "$volume" >/dev/null
fi
chmod 600 "$dir/password"
if ! docker network inspect "$net" >/dev/null 2>&1; then
    docker network create --internal --label "$label" "$net" >/dev/null
fi
[ "$(docker network inspect --format '{{index .Labels "opslink.postgres"}}/{{.Internal}}' "$net")" = "$id/true" ] || exit 43
docker run -d --name "$name" --label "$label" --restart unless-stopped \
    --network "$net" --network-alias db \
    --mount "type=volume,src=$volume,dst=/var/lib/postgresql" \
    --mount "type=bind,src=$dir/password,dst=/run/secrets/postgres_password,readonly" \
    -e POSTGRES_PASSWORD_FILE=/run/secrets/postgres_password \
    -e "POSTGRES_USER=$username" -e "POSTGRES_DB=$db" \
    --memory 512m --pids-limit 160 --shm-size 96m \
    --log-driver json-file --log-opt max-size=8m --log-opt max-file=3 \
    --health-cmd="pg_isready -q -h 127.0.0.1 -U $username -d $db" --health-interval=10s \
    --health-timeout=5s --health-retries=5 --health-start-period=20s \
    postgres:19-alpine -c shared_buffers=64MB -c max_connections=50 -c work_mem=2MB >/dev/null
"#);
    }
    script.push_str("container\n");
    match action {
        Action::Stop => script.push_str("docker stop --time 60 \"$cid\" >/dev/null\n"),
        Action::Start => script.push_str("docker start \"$cid\" >/dev/null\n"),
        Action::Backup => script.push_str(
            r#"
[ ! -L "$HOME/.opslink-postgres" ] && [ ! -L "$dir" ] && [ ! -L "$dir/backups" ] || exit 43
mkdir -p "$dir/backups"
chmod 700 "$dir" "$dir/backups"
out="$dir/backups/$(date -u +%Y%m%dT%H%M%SZ)-$job.dump"
tmp="$(mktemp "$dir/backups/.partial.XXXXXXXX")"
trap 'rm -f "$tmp"' EXIT
docker exec "$cid" pg_dump --no-password -Fc -U "$username" -d "$db" > "$tmp" || exit 45
[ -s "$tmp" ] && docker exec -i "$cid" pg_restore --list < "$tmp" >/dev/null || exit 45
[ ! -e "$out" ] && mv "$tmp" "$out" || exit 45
"#,
        ),
        _ => {}
    }
    if matches!(action, Action::Start | Action::Retry | Action::Create) {
        script.push_str(
            r#"
i=0
while [ "$i" -lt 30 ]; do
    docker exec "$cid" pg_isready -q -h 127.0.0.1 -U "$username" -d "$db" && break
    i=$((i+1))
    sleep 1
done
"#,
        );
    }
    script.push_str(
        r#"
state="$(docker container inspect --format '{{.State.Status}}' "$cid")"
case "$state" in
  running)
    if docker exec "$cid" pg_isready -q -h 127.0.0.1 -U "$username" -d "$db"; then
        echo healthy
    else
        docker container inspect --format '{{.State.Health.Status}}' "$cid"
    fi ;;
  exited|created) echo stopped ;;
  restarting) echo starting ;;
  *) echo unhealthy ;;
esac
"#,
    );
    Ok(format!("sh -c '{}'", script.replace('\'', "'\\''")))
}

type Outcome = (&'static str, &'static str, bool);
fn outcome(action: Action, exit: Option<u32>, stdout: &str) -> Outcome {
    match (exit, stdout.trim()) {
        (Some(41), _) => (
            "unknown",
            "无法访问 Docker，请检查 SSH 用户权限和服务状态",
            false,
        ),
        (Some(42), _) if action == Action::Check => (
            "missing",
            "未找到容器，请核实主机、数据卷和密码文件后再部署",
            true,
        ),
        (Some(43), _) => (
            "unknown",
            "容器、网络、数据卷归属或密码文件异常，已停止操作",
            false,
        ),
        (Some(45), _) => (
            "unknown",
            "备份或归档检查失败，请检查数据库和主机空间",
            false,
        ),
        (Some(0), "healthy") if action == Action::Backup => {
            ("healthy", "备份已写入目标主机，归档目录校验通过", true)
        }
        (Some(0), "healthy") if action != Action::Stop => ("healthy", "数据库已接受连接", true),
        (Some(0), "stopped") => (
            "stopped",
            "容器已停止",
            matches!(action, Action::Stop | Action::Check),
        ),
        (Some(0), "starting") => (
            "starting",
            "数据库正在启动，请稍后检查",
            action != Action::Backup,
        ),
        (Some(0), "unhealthy") => ("unhealthy", "健康检查异常，请检查远端容器日志", false),
        _ => (
            "unknown",
            "操作未确认，请检查远端 Docker、镜像及磁盘后刷新状态",
            false,
        ),
    }
}
async fn execute(
    st: &AppState,
    principal: &Principal,
    s: &Service,
    action: Action,
    job: i64,
) -> AppResult<Outcome> {
    principal.verify(st, s).await?;
    let pool = SshPool::strict();
    let result = async {
        let ssh = pool.get_or_connect(&s.host_id, &st.db, &st.vault).await?;
        principal.verify(st, s).await?;
        if ssh.host_id != s.host_id || ssh.fingerprint != s.fingerprint {
            return Err(stale());
        }
        let command = shell(s, action, job)?;
        let secs = match action {
            Action::Check => 30,
            Action::Start | Action::Stop => 100,
            _ => 900,
        };
        let result = ssh
            .exec_command(&command, Duration::from_secs(secs), 2048)
            .await?;
        // Never forward arbitrary remote output to the browser or the audit log.
        Ok(outcome(action, result.exit_code, &result.stdout))
    }
    .await;
    pool.disconnect_all().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    fn sample() -> Service {
        Service {
            id: Uuid::new_v4().to_string(),
            environment_id: "prod".into(),
            host_id: "host".into(),
            name: "orders".into(),
            database_name: "app".into(),
            username: "app_admin".into(),
            host_stamp: "abc".into(),
            fingerprint: "known".into(),
            status: "new".into(),
            actor: "admin".into(),
            updated: 0,
            last_backup: None,
            report: String::new(),
            job: None,
        }
    }

    #[test]
    fn deployment_has_no_public_ports_or_literal_credentials() {
        let mut s = sample();
        s.name = "$(never_interpolate_display_names)".into();
        let cmd = shell(&s, Action::Create, 1).unwrap();
        for item in [
            "--internal",
            "POSTGRES_PASSWORD_FILE=",
            "/var/lib/postgresql\"",
            "postgres:19-alpine",
            "--memory 512m",
            "--pids-limit 160",
        ] {
            assert!(cmd.contains(item));
        }
        for item in [
            "never_interpolate",
            "--publish",
            "POSTGRES_PASSWORD=",
            "--privileged",
        ] {
            assert!(!cmd.contains(item), "unexpected flag: {item}");
        }
        assert!(
            !cmd.split_once("docker run ")
                .unwrap()
                .1
                .split_once("postgres:19-alpine")
                .unwrap()
                .0
                .contains(" -p ")
        );
        for value in [
            "unsafe;",
            "_a",
            "pg_catalog",
            "-a",
            "template1",
            "a b",
            "admin\nls",
        ] {
            s.username = value.into();
            assert!(shell(&s, Action::Backup, 1).is_err());
        }
        assert!(
            !outcome(Action::Backup, Some(1), "private")
                .1
                .contains("private")
        );
    }

    #[tokio::test]
    async fn admission_state_audit_and_restart() -> AppResult<()> {
        let db = Database::open_in_memory()?;
        let id=db.with_conn(|c| {
            c.execute_batch("INSERT INTO hosts(id,name,hostname,username,auth_type,created_at,updated_at) VALUES ('host','host','127.0.0.1','test','password','','');
            INSERT INTO projects(id,name) VALUES('p','shop');
            INSERT INTO project_environments(id,project_id,name) VALUES ('prod','p','prod');")?;
            let s=sample();
            assert!(claim(c,&s,Action::Create,"admin","wrong").is_err());
            let n=claim(c,&s,Action::Create,"admin","orders")?;
            assert!(claim(c,&sample(),Action::Create,"admin","orders").is_err());
            finish(c,n,&s.id,"healthy","healthy",true,false)?;
            let load=||c.query_row(SELECT,[],row);
            let ready=load()?;
            assert_eq!(ready.job,Some(n));
            assert!(claim(c,&ready,Action::Start,"admin","orders").is_err());
            let backup=claim(c,&ready,Action::Backup,"admin","orders")?;
            assert!(claim(c,&ready,Action::Stop,"admin","orders").is_err());
            finish(c,backup,&s.id,"healthy","verified",true,true)?;
            assert!(load()?.last_backup.is_some());
            assert!(claim(c,&ready,Action::Stop,"admin","orders").is_err());
            let stop=claim(c,&load()?,Action::Stop,"admin","orders")?;
            assert_eq!(load()?.status,"pending");
            Ok(stop)
        }).await?;
        reconcile(&db).await?;
        db.with_conn(move |c| {
            let s = c.query_row(SELECT, [], row)?;
            assert_eq!(s.status, "unknown");
            assert_eq!(s.job, Some(id));
            assert!(claim(c, &s, Action::Backup, "admin", "orders").is_err());
            assert!(claim(c, &s, Action::Check, "admin", "").is_ok());
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn client_actions_are_scoped_and_never_issue_browser_credentials() -> AppResult<()> {
        let db = Database::open_in_memory()?;
        let st = AppState::new(crate::config::Config::from_env(), db.clone());
        st.vault
            .setup(
                &db,
                zeroize::Zeroizing::new("temporary-fixture-password".into()),
            )
            .await?;
        let epoch = st.vault.epoch().await.unwrap();
        // Port zero is deliberately unreachable. The worker must fail safely
        // after accepting a valid request and preserve the outcome in jobs.
        db.with_conn(|c| {
            c.execute_batch("INSERT INTO users(username,role,password) VALUES ('owner','admin',''),('reader','viewer','');
            INSERT INTO hosts(id,name,hostname,port,username,auth_type,created_at,updated_at)
             VALUES ('host','isolated','127.0.0.1',0,'test','password','','');
            INSERT INTO known_hosts(hostname,port,algorithm,fingerprint,first_seen_at,last_seen_at)
             VALUES ('127.0.0.1',0,'ssh-ed25519','known','','');
            INSERT INTO projects(id,name) VALUES('p','shop');
            INSERT INTO project_environments(id,project_id,name) VALUES('prod','p','prod');")?;
            Ok(())
        }).await?;
        let mut s = sample();
        s.host_stamp = target(&db, "host").await?.0;
        let id = s.id.clone();
        db.with_conn(move |c| {
            let job = claim(c, &s, Action::Create, "owner", "orders")?;
            finish(c, job, &s.id, "healthy", "ready", true, false)
        })
        .await?;
        for op in ["create", "retry", "remove", "start", "unknown"] {
            assert!(
                client_action(&st, "owner", "host", &id, op, &epoch, "request")
                    .await
                    .is_err()
            );
        }
        assert!(
            client_action(&st, "reader", "host", &id, "backup", &epoch, "request")
                .await
                .is_err()
        );
        assert!(
            client_action(&st, "owner", "other", &id, "stop", &epoch, "request")
                .await
                .is_err()
        );
        assert!(
            client_action(&st, "owner", "host", &id, "check", "expired", "request")
                .await
                .is_err()
        );
        db.with_conn(|c| {
            c.execute("UPDATE known_hosts SET fingerprint='changed'", [])?;
            Ok(())
        })
        .await?;
        assert!(
            client_action(&st, "owner", "host", &id, "backup", &epoch, "request")
                .await
                .is_err()
        );
        db.with_conn(|c| {
            assert_eq!(
                c.query_row("SELECT count(*) FROM jobs", [], |r| r.get::<_, i64>(0))?,
                1
            );
            c.execute("UPDATE known_hosts SET fingerprint='known'", [])?;
            Ok(())
        })
        .await?;
        let (stamp, fp) = super::super::projects::target(&db, "host").await?;
        db.with_conn(move |c|{
            c.execute_batch(r#"INSERT INTO client_keys(id,owner,name,digest,hint,scopes,expires,direct) VALUES('key','owner','test','test','test','["database"]',unixepoch()+60,1);
            INSERT INTO client_targets VALUES('key','host');"#)?;
            c.execute("INSERT INTO client_requests(id,key_id,request_id,host_id,tool,digest,stamp,payload,status,mode)
                VALUES('request','key','test','host','postgres_action','test',?,'','running','direct')",[format!("{stamp}:{fp}")])?;
            Ok(())
        }).await?;
        let ack = client_action(&st, "owner", "host", &id, "check", &epoch, "request").await?;
        assert_eq!(ack["service_id"], id);
        assert_eq!(ack["status"], "running");
        assert_eq!(ack["async"], true);
        let job = ack["job_id"].as_i64().unwrap();
        timeout(Duration::from_secs(5),async {
            loop {
                let done=db.with_conn(move|c|{
                    let state:String=c.query_row("SELECT status FROM jobs WHERE id=? AND kind='postgres.check' AND actor='owner'",[job],|r|r.get(0))?;
                    assert_eq!(c.query_row("SELECT count(*) FROM sessions",[],|r|r.get::<_,i64>(0))?,0);
                    Ok(matches!(state.as_str(),"failed"|"unknown"))
                }).await?;
                if done{return Ok::<(),AppError>(())}
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }).await.unwrap()?;
        st.vault.lock().await;
        assert!(matches!(
            client_action(&st, "owner", "host", &id, "check", &epoch, "request").await,
            Err(AppError::VaultLocked)
        ));
        Ok(())
    }

    #[test]
    #[ignore = "requires a local Docker host with postgres:19-alpine"]
    fn local_postgres_19_lifecycle() {
        struct Fixtures(String);
        impl Drop for Fixtures {
            fn drop(&mut self) {
                let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
                for (kind, suffix) in [("volume", "data"), ("network", "private")] {
                    let _ = Command::new("docker")
                        .args([kind, "rm", &format!("{}-{suffix}", self.0)])
                        .output();
                }
            }
        }
        let s = sample();
        let home = tempfile::tempdir_in("/tmp").unwrap();
        let dir = home.path().join(".opslink-postgres").join(&s.id);
        let guard = Fixtures(format!("opslink-pg-{}", s.id));
        let check = |action, expected| {
            let cmd = shell(&s, action, 22)
                .unwrap()
                .replace("$HOME", "$FIXTURE_HOME");
            let result = Command::new("sh")
                .args(["-c", &cmd])
                .env("FIXTURE_HOME", home.path())
                .output()
                .unwrap();
            let status = outcome(
                action,
                result.status.code().map(|v| v as u32),
                &String::from_utf8_lossy(&result.stdout),
            );
            assert_eq!(
                status.0,
                expected,
                "{action:?} failed, status {:?}",
                result.status.code()
            );
            assert!(status.2);
        };
        check(Action::Create, "healthy");
        check(Action::Check, "healthy");
        assert_eq!(std::fs::read(dir.join("password")).unwrap().len(), 65);
        let ports = Command::new("docker")
            .args(["port", &guard.0])
            .output()
            .unwrap();
        assert!(ports.status.success() && ports.stdout.is_empty());
        let query = |sql: &str| {
            let out = Command::new("docker")
                .args([
                    "exec",
                    &guard.0,
                    "psql",
                    "-U",
                    &s.username,
                    "-d",
                    &s.database_name,
                    "-Atc",
                    sql,
                ])
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap()
        };
        assert!(query("show server_version").starts_with("19"));
        query("create table verify(x int); insert into verify values (22)");
        check(Action::Backup, "healthy");
        let dump = std::fs::read_dir(dir.join("backups"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert!(std::fs::read(dump).unwrap().starts_with(b"PGDMP"));
        check(Action::Stop, "stopped");
        check(Action::Start, "healthy");
        assert_eq!(query("select x from verify").trim(), "22");
    }
}
