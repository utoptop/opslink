//! PostgreSQL is the durable, single-writer store. The old SQL dialect runs in
//! a disposable, private SQLite working database. No request can observe a write
//! before its PostgreSQL transaction commits. Never reconnect a stale cache.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::{
    params_from_iter,
    types::{Value, ValueRef},
};
use serde_json::{Value as Json, json};
use sqlx_core::{connection::Connection as _, query::query, row::Row as _};
use sqlx_postgres::PgConnection;
use std::{
    collections::BTreeMap,
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::{runtime::Handle, time::timeout};

const VERSION: i64 = Database::VERSION;
const BATCH: usize = 48;
type Result<T> = anyhow::Result<T>;
pub(super) struct Store {
    pg: Option<PgConnection>,
    tables: BTreeMap<String, Table>,
    ping: Instant,
    _work: tempfile::TempDir,
    _lease: std::fs::File,
}
struct Table {
    fields: Vec<String>,
    get: String,
    put: String,
}

impl Database {
    pub async fn open_postgres(path: PathBuf, url: String, import: bool) -> Result<Self> {
        tokio::task::spawn_blocking(move || Handle::current().block_on(open(path, url, import)))
            .await?
    }
    pub fn is_postgres(&self) -> bool {
        self.pg.is_some()
    }
}

async fn open(path: PathBuf, url: String, import: bool) -> Result<Database> {
    // Use exactly one connection, including for heartbeats and the session lock.
    let mut pg = timeout(Duration::from_secs(12), PgConnection::connect(&url))
        .await?
        .map_err(|_| {
            anyhow::anyhow!("PostgreSQL connection failed. Check database.url, TLS and credentials")
        })?;
    for stmt in [
        "SET search_path=pg_catalog",
        "SET statement_timeout='20s'",
        "SET synchronous_commit=on",
        "SET lock_timeout='5s'",
    ] {
        query(stmt).execute(&mut pg).await?;
    }
    let version: String = query("SHOW server_version_num")
        .fetch_one(&mut pg)
        .await?
        .try_get(0)?;
    anyhow::ensure!(
        version.parse::<i32>()? >= 190000,
        "PostgreSQL 19 or newer required"
    );
    let locked: bool = query("SELECT pg_try_advisory_lock(1330664275, 1279872587)")
        .fetch_one(&mut pg)
        .await?
        .try_get(0)?;
    anyhow::ensure!(
        locked,
        "Another OpsLink instance owns this PostgreSQL database"
    );
    let existed: bool = query("SELECT to_regnamespace('opslink') IS NOT NULL")
        .fetch_one(&mut pg)
        .await?
        .try_get(0)?;
    let mut source_version = VERSION;
    if existed {
        anyhow::ensure!(
            !import,
            "Refusing to import into an existing opslink schema"
        );
        let v: i64 = query("SELECT version FROM opslink.meta WHERE singleton")
            .fetch_one(&mut pg)
            .await?
            .try_get(0)?;
        anyhow::ensure!(
            (16..=VERSION).contains(&v),
            "Incompatible PostgreSQL schema. Expected version {VERSION}"
        );
        source_version = v;
    } else {
        anyhow::ensure!(
            import || !path.try_exists()?,
            "SQLite data found. Stop the previous instance and use --import-sqlite once"
        );
    }
    std::fs::create_dir_all(path.parent().unwrap())?;
    let work = tempfile::Builder::new()
        .prefix(".opslink-cache-")
        .tempdir_in(path.parent().unwrap())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(work.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    // After SIGKILL a hot cache can remain. Never reuse it. Only clean
    // application-created scratch files with a released OS file lock.
    let lease = std::fs::File::create_new(work.path().join(".opslink-primary-cache"))?;
    lease.try_lock()?;
    for e in std::fs::read_dir(path.parent().unwrap())?.flatten() {
        let dir = e.path();
        if dir == work.path()
            || !e
                .file_name()
                .to_string_lossy()
                .starts_with(".opslink-cache-")
            || !e.file_type().is_ok_and(|t| t.is_dir())
        {
            continue;
        }
        let marker = dir.join(".opslink-primary-cache");
        if !std::fs::symlink_metadata(&marker).is_ok_and(|t| t.is_file()) {
            continue;
        }
        if let Ok(lock) = std::fs::File::options().write(true).open(&marker)
            && lock.try_lock().is_ok()
        {
            for f in [
                "working.db",
                "working.db-journal",
                "working.db-wal",
                "working.db-shm",
            ] {
                let _ = std::fs::remove_file(dir.join(f));
            }
            let _ = std::fs::remove_file(marker);
            let _ = std::fs::remove_dir(dir);
        }
    }
    let cache = work.path().join("working.db");
    if import {
        let source =
            Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        check(&source)?;
        let v: i64 = source.query_row("SELECT max(version) FROM schema_migrations", [], |r| {
            r.get(0)
        })?;
        anyhow::ensure!((1..=VERSION).contains(&v), "Incompatible SQLite source");
        source.execute("VACUUM INTO ?", [cache.to_string_lossy().as_ref()])?;
    }
    let conn = Connection::open(cache)?;
    Database::migrate(&conn, source_version)?;
    if existed {
        restore(&conn, &inspect(&conn)?, &mut pg, source_version).await?;
        if source_version < VERSION {
            Database::configure_and_migrate(&conn)?;
        }
    }
    let tables = inspect(&conn)?;
    check(&conn)?;
    watch(&conn, &tables)?;
    if !existed {
        for name in tables.keys() {
            conn.execute(
                &format!(r#"INSERT INTO temp._changed SELECT '{name}',rowid FROM main."{name}""#),
                [],
            )?;
        }
        let mut tx = pg.begin().await?;
        for stmt in [
            "CREATE SCHEMA opslink",
            "REVOKE ALL ON SCHEMA opslink FROM PUBLIC",
            "CREATE TABLE opslink.meta(singleton boolean PRIMARY KEY CHECK(singleton), version bigint NOT NULL)",
            "CREATE TABLE opslink.records(relation text NOT NULL,row_id bigint NOT NULL,body jsonb NOT NULL,PRIMARY KEY(relation,row_id))",
        ] {
            query(stmt).execute(&mut *tx).await?;
        }
        query("INSERT INTO opslink.meta VALUES (true,$1)")
            .bind(VERSION)
            .execute(&mut *tx)
            .await?;
        send_changes(&conn, &tables, &mut tx).await?;
        tx.commit().await?;
    }
    if source_version < VERSION {
        // Migrations ran before watch(). Publish only new or reshaped rows.
        for (version, table) in [
            (17, "sso_links"),
            (18, "client_keys"),
            (18, "client_requests"),
            (19, "metric_archive"),
            (21, "metric_rollups"),
            (21, "client_requests"),
            (21, "client_keys"),
            (22, "ws_spaces"),
            (22, "ws_members"),
            (22, "ws_groups"),
            (22, "ws_resources"),
            (22, "ws_changes"),
            (22, "ws_edges"),
            (22, "sqlite_sequence"),
            (30, "oauth_auth_codes"),
            (30, "oauth_tokens"),
            (31, "github_account_meta"),
            (32, "iam_users"),
            (32, "iam_orgs"),
            (32, "iam_spaces"),
            (32, "iam_devices"),
            (32, "iam_key_tools"),
            (32, "oauth_clients"),
            (32, "oauth_tokens"),
            (32, "oauth_auth_codes"),
            (32, "client_requests"),
            (33, "github_registration_flows"),
        ] {
            if source_version < version {
                conn.execute(
                    &format!(
                        "INSERT OR IGNORE INTO temp._changed SELECT '{table}',rowid FROM {table}"
                    ),
                    [],
                )?;
            }
        }
        conn.execute("INSERT INTO temp._changed SELECT 'schema_migrations',rowid FROM schema_migrations WHERE version>?1", [source_version])?;
        let mut tx = pg.begin().await?;
        send_changes(&conn, &tables, &mut tx).await?;
        query("UPDATE opslink.meta SET version=$1 WHERE singleton")
            .bind(VERSION)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    let store = Store {
        pg: Some(pg),
        tables,
        ping: Instant::now(),
        _work: work,
        _lease: lease,
    };
    Ok(Database {
        conn: Arc::new(Mutex::new(conn)),
        pg: Some(Arc::new(Mutex::new(store))),
    })
}

fn check(c: &Connection) -> Result<()> {
    anyhow::ensure!(
        c.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))? == "ok",
        "Storage integrity check failed"
    );
    anyhow::ensure!(
        !c.prepare("PRAGMA foreign_key_check")?.exists([])?,
        "Foreign key check failed"
    );
    Ok(())
}

fn inspect(c: &Connection) -> Result<BTreeMap<String, Table>> {
    let mut tables = BTreeMap::new();
    let mut stmt=c.prepare("SELECT name FROM sqlite_master WHERE type='table' AND (name NOT GLOB 'sqlite_*' OR name='sqlite_sequence')")?;
    for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
        let name = row?;
        let valid = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        anyhow::ensure!(valid(&name), "Unexpected table name");
        let mut q = c.prepare("SELECT name FROM pragma_table_info(?) ORDER BY cid")?;
        let fields = q
            .query_map([&name], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        anyhow::ensure!(
            !fields.is_empty()
                && fields
                    .iter()
                    .all(|s| valid(s) && !s.eq_ignore_ascii_case("rowid")),
            "Unexpected column"
        );
        let cols = fields
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(",");
        let marks = ",?".repeat(fields.len());
        let get = format!("SELECT {cols} FROM main.\"{name}\" WHERE rowid=?");
        let put = format!("INSERT INTO main.\"{name}\"(rowid,{cols}) VALUES(?{marks})");
        tables.insert(name, Table { fields, get, put });
    }
    Ok(tables)
}

fn watch(c: &Connection, tables: &BTreeMap<String, Table>) -> Result<()> {
    // TEMP triggers also see cascade deletes, INSERT OR REPLACE and rollbacks.
    c.execute_batch("PRAGMA recursive_triggers=ON; CREATE TEMP TABLE _changed(t TEXT,k INTEGER,PRIMARY KEY(t,k)) WITHOUT ROWID;")?;
    for name in tables.keys().filter(|s| *s != "sqlite_sequence") {
        for (op, refs) in [
            ("INSERT", &["NEW"][..]),
            ("DELETE", &["OLD"][..]),
            ("UPDATE", &["NEW", "OLD"][..]),
        ] {
            let body = refs
                .iter()
                .map(|r| {
                    format!(
                        "INSERT INTO _changed VALUES('{name}',{r}.rowid) ON CONFLICT DO NOTHING;"
                    )
                })
                .collect::<String>();
            c.execute_batch(&format!(r#"CREATE TEMP TRIGGER "pg_{op}_{name}" AFTER {op} ON main."{name}" BEGIN {body} END;"#))?;
        }
    }
    Ok(())
}

fn encode(v: ValueRef<'_>) -> rusqlite::Result<Json> {
    Ok(match v {
        ValueRef::Null => Json::Null,
        ValueRef::Integer(n) => json!(n),
        ValueRef::Real(n) => json!({"real":n.to_bits().to_string()}),
        ValueRef::Text(s) if s.contains(&0) => json!({"text":STANDARD.encode(s)}),
        ValueRef::Text(s) => Json::String(
            std::str::from_utf8(s)
                .map_err(|_| rusqlite::Error::InvalidQuery)?
                .to_owned(),
        ),
        ValueRef::Blob(b) => json!({"blob":STANDARD.encode(b)}),
    })
}

fn decode(v: &Json) -> Result<Value> {
    Ok(if v.is_null() {
        Value::Null
    } else if let Some(i) = v.as_i64() {
        Value::Integer(i)
    } else if let Some(s) = v.as_str() {
        Value::Text(s.to_owned())
    } else if let Some(s) = v["blob"].as_str() {
        Value::Blob(STANDARD.decode(s)?)
    } else if let Some(s) = v["real"].as_str() {
        Value::Real(f64::from_bits(s.parse()?))
    } else if let Some(s) = v["text"].as_str() {
        Value::Text(String::from_utf8(STANDARD.decode(s)?)?)
    } else {
        anyhow::bail!("Invalid PostgreSQL field")
    })
}

async fn restore(
    c: &Connection,
    tables: &BTreeMap<String, Table>,
    pg: &mut PgConnection,
    expected: i64,
) -> Result<()> {
    let triggers = c
        .prepare("SELECT name,sql FROM sqlite_master WHERE type='trigger'")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    c.execute_batch("PRAGMA foreign_keys=OFF; BEGIN;")?;
    for (name, _) in &triggers {
        c.execute_batch(&format!("DROP TRIGGER \"{name}\";"))?;
    }
    for name in tables.keys() {
        c.execute(&format!("DELETE FROM main.\"{name}\""), [])?;
    }
    let mut seq = Vec::new();
    let (mut rel, mut id) = (String::new(), i64::MIN);
    loop {
        let rows=query("SELECT relation,row_id,body::text FROM opslink.records WHERE (relation,row_id)>($1,$2) ORDER BY relation,row_id LIMIT $3")
            .bind(&rel).bind(id).bind(BATCH as i64).fetch_all(&mut *pg).await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            rel = row.try_get(0)?;
            id = row.try_get(1)?;
            let table = tables
                .get(&rel)
                .ok_or_else(|| anyhow::anyhow!("Unknown PostgreSQL relation"))?;
            let body: Json = serde_json::from_str(row.try_get::<&str, _>(2)?)?;
            anyhow::ensure!(
                body.as_object().map(|o| o.len()) == Some(table.fields.len()),
                "Incompatible PostgreSQL row"
            );
            let mut values = vec![Value::Integer(id)];
            for f in &table.fields {
                values.push(decode(
                    body.get(f)
                        .ok_or_else(|| anyhow::anyhow!("Missing field"))?,
                )?);
            }
            if rel == "sqlite_sequence" {
                seq.push(values);
            } else {
                c.prepare_cached(&table.put)?
                    .execute(params_from_iter(values))?;
            }
        }
    }
    // Explicit INTEGER PRIMARY KEY insertion advances generated sequences.
    c.execute("DELETE FROM sqlite_sequence", [])?;
    for row in seq {
        c.execute(&tables["sqlite_sequence"].put, params_from_iter(row))?;
    }
    for (_, sql) in &triggers {
        c.execute_batch(sql)?;
    }
    c.execute_batch("COMMIT; PRAGMA foreign_keys=ON;")?;
    let ver: i64 = c.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
        r.get(0)
    })?;
    anyhow::ensure!(ver == expected, "Incompatible storage version");
    Ok(())
}

async fn send_changes(
    c: &Connection,
    tables: &BTreeMap<String, Table>,
    pg: &mut PgConnection,
) -> Result<()> {
    // sqlite_sequence is an internal table which cannot have user triggers.
    // Only affected AUTOINCREMENT tables can have advanced. These internal
    // sequence rows are never deleted by the application.
    c.execute(
        "INSERT OR IGNORE INTO temp._changed SELECT 'sqlite_sequence',rowid
               FROM sqlite_sequence WHERE name IN (SELECT t FROM temp._changed)",
        [],
    )?;
    loop {
        let keys = c
            .prepare_cached("SELECT t,k FROM temp._changed ORDER BY t,k LIMIT ?")?
            .query_map([BATCH], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if keys.is_empty() {
            break;
        }
        let mut payload = String::from("[");
        for (name, id) in &keys {
            let table = &tables[name];
            let body = c
                .prepare_cached(&table.get)?
                .query_row([id], |r| {
                    let mut obj = serde_json::Map::new();
                    for (i, col) in table.fields.iter().enumerate() {
                        obj.insert(col.clone(), encode(r.get_ref(i)?)?);
                    }
                    Ok(Json::Object(obj))
                })
                .optional()?;
            if payload.len() > 1 {
                payload.push(',');
            }
            payload.push_str(&serde_json::to_string(
                &json!({"rel":name,"id":id,"data":body}),
            )?);
            c.prepare_cached("DELETE FROM temp._changed WHERE t=? AND k=?")?
                .execute(params![name, id])?;
            if payload.len() >= 1024 * 1024 {
                break;
            }
        }
        payload.push(']');
        query("WITH items AS (SELECT * FROM jsonb_to_recordset($1::jsonb) AS x(rel text,id bigint,data jsonb)),
               removed AS (DELETE FROM opslink.records r USING items i WHERE i.data IS NULL AND (r.relation,r.row_id)=(i.rel,i.id))
               INSERT INTO opslink.records(relation,row_id,body) SELECT rel,id,data FROM items WHERE data IS NOT NULL
               ON CONFLICT(relation,row_id) DO UPDATE SET body=EXCLUDED.body WHERE records.body IS DISTINCT FROM EXCLUDED.body").bind(payload).execute(&mut *pg).await?;
    }
    Ok(())
}

impl Store {
    pub(super) fn available(&self) -> bool {
        self.pg.is_some()
    }
    pub(super) fn flush(&mut self, c: &Connection) -> AppResult<()> {
        let mut pg = self
            .pg
            .take()
            .ok_or(AppError::Internal("PostgreSQL offline".into()))?;
        let action = async {
            anyhow::ensure!(c.is_autocommit(), "Unfinished transaction");
            if c.prepare_cached("SELECT 1 FROM temp._changed LIMIT 1")?
                .exists([])?
            {
                let mut tx = pg.begin().await?;
                send_changes(c, &self.tables, &mut tx).await?;
                tx.commit().await?;
                self.ping = Instant::now();
            } else if self.ping.elapsed() >= Duration::from_secs(4) {
                pg.ping().await?;
                self.ping = Instant::now();
            }
            Ok::<_, anyhow::Error>(())
        };
        if !matches!(
            Handle::current().block_on(timeout(Duration::from_secs(30), action)),
            Ok(Ok(()))
        ) {
            tracing::error!("PostgreSQL unavailable or commit failed. Discarding working copy");
            return Err(AppError::Internal("PostgreSQL unavailable".into()));
        }
        self.pg = Some(pg);
        Ok(())
    }
}
