mod metric_history;
pub mod models;
mod postgres;

use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};

use crate::db::models::{
    ActionKind, ActionProposalRecord, AiChatMessageRecord, AiChatSessionRecord,
    AiGlobalSettingsRecord, AiProviderRecord, AuditLogRecord, AuthType, HostRecord,
    KnownHostRecord, NewAuditLog, ProposalStatus, ProviderType, ProxyMode, RiskLevel,
    SessionRecord, SnippetRecord, VaultMeta,
};
use crate::error::{AppError, AppResult};

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
    pg: Option<Arc<Mutex<postgres::Store>>>,
}

impl Database {
    pub const VERSION: i64 = 33;
    pub fn open(path: &Path) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                AppError::Internal(format!(
                    "failed to create data dir {}: {e}",
                    parent.display()
                ))
            })?;
        }

        let conn = Connection::open(path)?;
        Self::configure_and_migrate(&conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            pg: None,
        })
    }

    pub fn open_in_memory() -> AppResult<Self> {
        let conn = Connection::open_in_memory()?;
        Self::configure_and_migrate(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            pg: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn open_at_version(path: &Path, target: i64) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                AppError::Internal(format!(
                    "failed to create data dir {}: {e}",
                    parent.display()
                ))
            })?;
        }
        let conn = Connection::open(path)?;
        Self::migrate(&conn, target)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            pg: None,
        })
    }

    fn configure_and_migrate(conn: &Connection) -> AppResult<()> {
        Self::migrate(conn, Self::VERSION)
    }

    fn migrate(conn: &Connection, target: i64) -> AppResult<()> {
        conn.set_prepared_statement_cache_capacity(48);
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            PRAGMA temp_store = FILE;
            PRAGMA wal_autocheckpoint = 512;
            PRAGMA journal_size_limit = 8388608;
            ",
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            )",
            [],
        )?;

        let current_version: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )?;

        if current_version > target {
            return Err(AppError::Internal(
                "Database schema is newer than this build".into(),
            ));
        }
        if current_version < 1 {
            conn.execute_batch(
                "
                BEGIN;

                CREATE TABLE IF NOT EXISTS vault_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    password_hash TEXT NOT NULL,
                    kdf_salt TEXT NOT NULL,
                    canary_ciphertext TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

                CREATE TABLE IF NOT EXISTS hosts (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    port INTEGER NOT NULL DEFAULT 22,
                    username TEXT NOT NULL,
                    auth_type TEXT NOT NULL CHECK (auth_type IN ('password', 'private_key')),
                    encrypted_password TEXT,
                    encrypted_private_key TEXT,
                    encrypted_passphrase TEXT,
                    jump_host_id TEXT REFERENCES hosts(id) ON DELETE SET NULL,
                    tags TEXT NOT NULL DEFAULT '[]',
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS known_hosts (
                    hostname TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    algorithm TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    PRIMARY KEY (hostname, port)
                );

                CREATE TABLE IF NOT EXISTS snippets (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    command TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    tags TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                COMMIT;
                ",
            )?;

            let now = Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                params![1i64, now],
            )?;
        }

        if current_version < 2 {
            conn.execute_batch(
                "
                BEGIN;

                CREATE TABLE IF NOT EXISTS host_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                    sampled_at TEXT NOT NULL,
                    cpu_percent REAL,
                    load1 REAL NOT NULL DEFAULT 0,
                    load5 REAL NOT NULL DEFAULT 0,
                    load15 REAL NOT NULL DEFAULT 0,
                    mem_total_kb INTEGER NOT NULL DEFAULT 0,
                    mem_used_kb INTEGER NOT NULL DEFAULT 0,
                    mem_used_percent REAL NOT NULL DEFAULT 0,
                    swap_total_kb INTEGER NOT NULL DEFAULT 0,
                    swap_used_kb INTEGER NOT NULL DEFAULT 0,
                    net_rx_bps REAL,
                    net_tx_bps REAL,
                    disk_max_percent REAL NOT NULL DEFAULT 0,
                    container_running INTEGER NOT NULL DEFAULT 0,
                    container_total INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_host_metrics_host_time
                    ON host_metrics(host_id, sampled_at DESC);

                COMMIT;
                ",
            )?;

            let now = Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                params![2i64, now],
            )?;
        }

        if current_version < 3 {
            conn.execute_batch(
                "
                BEGIN;

                CREATE TABLE IF NOT EXISTS ai_settings (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    encrypted_global_proxy_url TEXT,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ai_providers (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    provider_type TEXT NOT NULL CHECK (provider_type IN ('gemini', 'openai')),
                    base_url TEXT NOT NULL,
                    model TEXT NOT NULL,
                    encrypted_api_key TEXT NOT NULL,
                    proxy_mode TEXT NOT NULL CHECK (proxy_mode IN ('direct', 'global', 'custom')) DEFAULT 'global',
                    encrypted_custom_proxy_url TEXT,
                    is_default INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ai_action_proposals (
                    id TEXT PRIMARY KEY,
                    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                    provider_id TEXT,
                    title TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    action_kind TEXT NOT NULL CHECK (action_kind IN ('shell_command', 'config_patch', 'docker_action', 'sysctl_tune')),
                    command TEXT NOT NULL,
                    target_path TEXT,
                    config_diff TEXT,
                    new_file_content TEXT,
                    risk_level TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
                    rollback_plan TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'executing', 'succeeded', 'failed', 'rejected')) DEFAULT 'pending',
                    exit_code INTEGER,
                    output_log TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    decided_at TEXT,
                    completed_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_ai_proposals_host_created
                    ON ai_action_proposals(host_id, created_at DESC);

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    category TEXT NOT NULL,
                    host_id TEXT,
                    host_name TEXT,
                    action TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    status TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp
                    ON audit_logs(timestamp DESC);

                COMMIT;
                ",
            )?;

            let now = Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                params![3i64, now],
            )?;
        }

        if current_version < 4 {
            conn.execute_batch(
                "
                BEGIN;

                CREATE TABLE IF NOT EXISTS ai_sessions (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    scope_mode TEXT NOT NULL DEFAULT 'single',
                    host_ids_json TEXT NOT NULL DEFAULT '[]',
                    provider_id TEXT,
                    model TEXT,
                    watch_enabled INTEGER NOT NULL DEFAULT 0,
                    watch_interval_secs INTEGER NOT NULL DEFAULT 30,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ai_sessions_updated
                    ON ai_sessions(updated_at DESC);

                CREATE TABLE IF NOT EXISTS ai_messages (
                    id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL REFERENCES ai_sessions(id) ON DELETE CASCADE,
                    role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
                    content TEXT NOT NULL,
                    tools_json TEXT NOT NULL DEFAULT '[]',
                    proposal_ids_json TEXT NOT NULL DEFAULT '[]',
                    error TEXT,
                    model TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ai_messages_session_created
                    ON ai_messages(session_id, created_at ASC);

                COMMIT;
                ",
            )?;

            let now = Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                params![4i64, now],
            )?;
        }

        if current_version < 5 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch("
                CREATE TABLE IF NOT EXISTS monitor_incidents (
                    id INTEGER PRIMARY KEY, host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                    metric TEXT NOT NULL, severity TEXT NOT NULL, message TEXT NOT NULL,
                    started_at TEXT NOT NULL, last_seen TEXT NOT NULL, resolved_at TEXT
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_incident_open ON monitor_incidents(host_id,metric) WHERE resolved_at IS NULL;
                CREATE TABLE IF NOT EXISTS ai_files (
                    id TEXT PRIMARY KEY,
                    message_id TEXT NOT NULL REFERENCES ai_messages(id) ON DELETE CASCADE,
                    name TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL,
                    encrypted_data TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ai_files_message ON ai_files(message_id);
            ")?;
            tx.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES (5, ?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 6 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v6.sql"))?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES(6,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 7 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v7.sql"))?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES(7,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 8 {
            // Keep the wire protocol for older databases. Nexus uses OpenAI framing.
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch("ALTER TABLE ai_providers ADD COLUMN gateway TEXT CHECK(gateway IS NULL OR (gateway='nexus' AND provider_type='openai'))")?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES(8,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 9 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v9.sql"))?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES(9,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 10 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v10.sql"))?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES(10,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 11 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v11.sql"))?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES(11,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 12 {
            // SQLite documented table-rebuild pattern: toggle foreign_keys outside the transaction.
            conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
            let res: AppResult<()> = (|| {
                let tx = conn.unchecked_transaction()?;
                tx.execute_batch(include_str!("v12.sql"))?;
                tx.execute(
                    "INSERT INTO schema_migrations VALUES(12,?1)",
                    [Utc::now().to_rfc3339()],
                )?;
                tx.commit()?;
                Ok(())
            })();
            let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
            res?;
        }
        if current_version < 13 {
            conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
            let res: AppResult<()> = (|| {
                let tx = conn.unchecked_transaction()?;
                tx.execute_batch(include_str!("v13.sql"))?;
                tx.execute(
                    "INSERT INTO schema_migrations VALUES(13,?1)",
                    [Utc::now().to_rfc3339()],
                )?;
                tx.commit()?;
                Ok(())
            })();
            let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
            res?;
        }
        if current_version < 14 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v14.sql"))?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES(14,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 15 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("auth_v15.sql"))?;
            tx.execute_batch(include_str!("projects_v15.sql"))?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES(15,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 16 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v16.sql"))?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES(16,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 17 && target >= 17 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v17.sql"))?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES (17,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 18 && target >= 18 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v18.sql"))?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES (18,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 19 && target >= 19 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v19.sql"))?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES (19,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 20 && target >= 20 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v20.sql"))?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES(20,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 21 && target >= 21 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v21.sql"))?;
            tx.execute_batch(include_str!("service_v21.sql"))?;
            tx.execute_batch(include_str!("monitor_v21.sql"))?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES(21,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 22 && target >= 22 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("client_v22.sql"))?;
            tx.execute_batch(include_str!("workspace_v22.sql"))?;
            tx.execute_batch(include_str!("../api/workspaces/cloud/schema.sql"))?;
            tx.execute_batch(include_str!("../api/workspaces/failover.sql"))?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(AppError::Internal(
                    "v22 migration foreign key violation".into(),
                ));
            }
            tx.execute(
                "INSERT INTO schema_migrations VALUES(22,?1)",
                [Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }
        if current_version < 23 && target >= 23 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v23.sql"))?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(AppError::Internal("v23 migration foreign key violation".into()));
            }
            tx.execute("INSERT INTO schema_migrations VALUES(23,?1)", [Utc::now().to_rfc3339()])?;
            tx.commit()?;
        }
        if current_version < 24 && target >= 24 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v24.sql"))?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(AppError::Internal("v24 migration foreign key violation".into()));
            }
            tx.execute("INSERT INTO schema_migrations VALUES(24,?1)", [Utc::now().to_rfc3339()])?;
            tx.commit()?;
        }
        if current_version < 25 && target >= 25 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v25.sql"))?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(AppError::Internal("v25 migration foreign key violation".into()));
            }
            tx.execute("INSERT INTO schema_migrations VALUES(25,?1)", [Utc::now().to_rfc3339()])?;
            tx.commit()?;
        }
        if current_version < 26 && target >= 26 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v26.sql"))?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(AppError::Internal("v26 migration foreign key violation".into()));
            }
            tx.execute("INSERT INTO schema_migrations VALUES(26,?1)", [Utc::now().to_rfc3339()])?;
            tx.commit()?;
        }
        if current_version < 27 && target >= 27 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v27.sql"))?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(AppError::Internal("v27 migration foreign key violation".into()));
            }
            tx.execute("INSERT INTO schema_migrations VALUES(27,?1)", [Utc::now().to_rfc3339()])?;
            tx.commit()?;
        }
        if current_version < 28 && target >= 28 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v28.sql"))?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(AppError::Internal("v28 migration foreign key violation".into()));
            }
            tx.execute("INSERT INTO schema_migrations VALUES(28,?1)", [Utc::now().to_rfc3339()])?;
            tx.commit()?;
        }
        if current_version < 29 && target >= 29 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v29.sql"))?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(AppError::Internal("v29 migration foreign key violation".into()));
            }
            tx.execute("INSERT INTO schema_migrations VALUES(29,?1)", [Utc::now().to_rfc3339()])?;
            tx.commit()?;
        }
        if current_version < 30 && target >= 30 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("oauth_v30.sql"))?;
            tx.execute_batch(include_str!("v30.sql"))?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(AppError::Internal("v30 migration foreign key violation".into()));
            }
            tx.execute("INSERT INTO schema_migrations VALUES(30,?1)", [Utc::now().to_rfc3339()])?;
            tx.commit()?;
        }
        if current_version < 31 && target >= 31 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("github_accounts_v31.sql"))?;
            tx.execute_batch(include_str!("github_events_v31.sql"))?;
            tx.execute_batch(include_str!("github_sync_v31.sql"))?;
            tx.execute_batch(include_str!("v31.sql"))?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(AppError::Internal("v31 migration foreign key violation".into()));
            }
            tx.execute("INSERT INTO schema_migrations VALUES(31,?1)", [Utc::now().to_rfc3339()])?;
            tx.commit()?;
        }
        if current_version < 32 && target >= 32 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v32.sql"))?;
            tx.execute_batch(include_str!("iam_clients_v32.sql"))?;
            tx.execute_batch(include_str!("iam_integrations_v32.sql"))?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(AppError::Internal("v32 migration foreign key violation".into()));
            }
            tx.execute("INSERT INTO schema_migrations VALUES(32,?1)", [Utc::now().to_rfc3339()])?;
            tx.commit()?;
        }
        if current_version < 33 && target >= 33 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(include_str!("v33.sql"))?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(AppError::Internal("v33 migration foreign key violation".into()));
            }
            tx.execute("INSERT INTO schema_migrations VALUES(33,?1)", [Utc::now().to_rfc3339()])?;
            tx.commit()?;
        }
        Ok(())
    }

    pub async fn with_conn<F, T>(&self, f: F) -> AppResult<T>
    where
        F: FnOnce(&Connection) -> AppResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = self.conn.clone();
        let pg = self.pg.clone();
        tokio::task::spawn_blocking(move || {
            let guard = conn
                .lock()
                .map_err(|_| AppError::Internal("database mutex poisoned".to_string()))?;
            let Some(pg) = pg else {
                return f(&guard);
            };
            let mut store = pg
                .lock()
                .map_err(|_| AppError::Internal("PostgreSQL worker unavailable".into()))?;
            if !store.available() {
                return Err(AppError::Internal("PostgreSQL unavailable".into()));
            }
            let result = f(&guard);
            // Failed handlers may have committed audit events before returning.
            store.flush(&guard)?;
            result
        })
        .await
        .map_err(|e| AppError::Internal(format!("database worker join error: {e}")))?
    }

    pub async fn journal_mode(&self) -> AppResult<String> {
        self.with_conn(|conn| {
            let mode: String = conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
            Ok(mode)
        })
        .await
    }

    // --- Vault Metadata ---

    pub async fn get_vault_meta(&self) -> AppResult<Option<VaultMeta>> {
        self.with_conn(|conn| {
            let meta = conn
                .query_row(
                    "SELECT password_hash, kdf_salt, canary_ciphertext, created_at, updated_at
                     FROM vault_meta WHERE id = 1",
                    [],
                    |row| {
                        Ok(VaultMeta {
                            password_hash: row.get(0)?,
                            kdf_salt: row.get(1)?,
                            canary_ciphertext: row.get(2)?,
                            created_at: row.get(3)?,
                            updated_at: row.get(4)?,
                        })
                    },
                )
                .optional()?;
            Ok(meta)
        })
        .await
    }

    pub async fn insert_vault_meta(&self, meta: VaultMeta) -> AppResult<()> {
        self.with_conn(move |conn| {
            let exists: bool = conn
                .query_row("SELECT EXISTS(SELECT 1 FROM vault_meta WHERE id = 1)", [], |r| {
                    r.get(0)
                })?;
            if exists {
                return Err(AppError::VaultAlreadyInitialized);
            }
            conn.execute(
                "INSERT INTO vault_meta (id, password_hash, kdf_salt, canary_ciphertext, created_at, updated_at)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5)",
                params![
                    meta.password_hash,
                    meta.kdf_salt,
                    meta.canary_ciphertext,
                    meta.created_at,
                    meta.updated_at
                ],
            )?;
            Ok(())
        })
        .await
    }

    // --- Sessions ---

    pub async fn insert_session(&self, session: SessionRecord) -> AppResult<()> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO sessions (token_hash, created_at, expires_at, last_seen_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    session.token_hash,
                    session.created_at,
                    session.expires_at,
                    session.last_seen_at
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn get_session(&self, token_hash: String) -> AppResult<Option<SessionRecord>> {
        self.with_conn(move |conn| {
            let rec = conn
                .query_row(
                    "SELECT token_hash, created_at, expires_at, last_seen_at
                     FROM sessions WHERE token_hash = ?1",
                    params![token_hash],
                    |row| {
                        Ok(SessionRecord {
                            token_hash: row.get(0)?,
                            created_at: row.get(1)?,
                            expires_at: row.get(2)?,
                            last_seen_at: row.get(3)?,
                        })
                    },
                )
                .optional()?;
            Ok(rec)
        })
        .await
    }

    pub async fn touch_session(&self, token_hash: String, now: String) -> AppResult<()> {
        self.with_conn(move |conn| {
            conn.execute(
                "UPDATE sessions SET last_seen_at = ?1 WHERE token_hash = ?2",
                params![now, token_hash],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn delete_session(&self, token_hash: String) -> AppResult<()> {
        self.with_conn(move |conn| {
            conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?1",
                params![token_hash],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn prune_expired_sessions(&self, now_rfc3339: String) -> AppResult<usize> {
        self.with_conn(move |conn| {
            let deleted = conn.execute(
                "DELETE FROM sessions WHERE expires_at <= ?1",
                params![now_rfc3339],
            )?;
            Ok(deleted)
        })
        .await
    }

    // --- Hosts ---

    pub async fn list_hosts(&self) -> AppResult<Vec<HostRecord>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, hostname, port, username, auth_type,
                        encrypted_password, encrypted_private_key, encrypted_passphrase,
                        jump_host_id, tags, notes, created_at, updated_at
                 FROM hosts
                 ORDER BY name COLLATE NOCASE ASC",
            )?;
            let rows = stmt.query_map([], map_host_row)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn get_host(&self, id: String) -> AppResult<Option<HostRecord>> {
        self.with_conn(move |conn| {
            let host = conn
                .prepare_cached(
                    "SELECT id, name, hostname, port, username, auth_type,
                            encrypted_password, encrypted_private_key, encrypted_passphrase,
                            jump_host_id, tags, notes, created_at, updated_at
                     FROM hosts WHERE id = ?1",
                )?
                .query_row(params![id], map_host_row)
                .optional()?;
            Ok(host)
        })
        .await
    }

    pub async fn insert_host(&self, host: HostRecord) -> AppResult<()> {
        self.with_conn(move |conn| {
            let tags_json = serde_json::to_string(&host.tags)?;
            conn.execute(
                "INSERT INTO hosts (
                    id, name, hostname, port, username, auth_type,
                    encrypted_password, encrypted_private_key, encrypted_passphrase,
                    jump_host_id, tags, notes, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    host.id,
                    host.name,
                    host.hostname,
                    i64::from(host.port),
                    host.username,
                    host.auth_type.as_str(),
                    host.encrypted_password,
                    host.encrypted_private_key,
                    host.encrypted_passphrase,
                    host.jump_host_id,
                    tags_json,
                    host.notes,
                    host.created_at,
                    host.updated_at,
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn update_host(&self, host: HostRecord) -> AppResult<bool> {
        self.with_conn(move |conn| {
            let tags_json = serde_json::to_string(&host.tags)?;
            let affected = conn.execute(
                "UPDATE hosts SET
                    name = ?2,
                    hostname = ?3,
                    port = ?4,
                    username = ?5,
                    auth_type = ?6,
                    encrypted_password = ?7,
                    encrypted_private_key = ?8,
                    encrypted_passphrase = ?9,
                    jump_host_id = ?10,
                    tags = ?11,
                    notes = ?12,
                    updated_at = ?13
                 WHERE id = ?1",
                params![
                    host.id,
                    host.name,
                    host.hostname,
                    i64::from(host.port),
                    host.username,
                    host.auth_type.as_str(),
                    host.encrypted_password,
                    host.encrypted_private_key,
                    host.encrypted_passphrase,
                    host.jump_host_id,
                    tags_json,
                    host.notes,
                    host.updated_at,
                ],
            )?;
            Ok(affected > 0)
        })
        .await
    }

    pub async fn delete_host(&self, id: String) -> AppResult<bool> {
        self.with_conn(move |conn| {
            let affected = conn.execute("DELETE FROM hosts WHERE id = ?1", params![id])?;
            Ok(affected > 0)
        })
        .await
    }

    // --- Known Hosts (TOFU) ---

    pub async fn get_known_host(
        &self,
        hostname: String,
        port: u16,
    ) -> AppResult<Option<KnownHostRecord>> {
        self.with_conn(move |conn| {
            let rec = conn
                .prepare_cached(
                    "SELECT hostname, port, algorithm, fingerprint, first_seen_at, last_seen_at
                     FROM known_hosts WHERE hostname = ?1 AND port = ?2",
                )?
                .query_row(params![hostname, i64::from(port)], map_known_host_row)
                .optional()?;
            Ok(rec)
        })
        .await
    }

    pub async fn list_known_hosts(&self) -> AppResult<Vec<KnownHostRecord>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT hostname, port, algorithm, fingerprint, first_seen_at, last_seen_at
                 FROM known_hosts",
            )?;
            let rows = stmt.query_map([], map_known_host_row)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn upsert_known_host(&self, rec: KnownHostRecord) -> AppResult<()> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO known_hosts (hostname, port, algorithm, fingerprint, first_seen_at, last_seen_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(hostname, port) DO UPDATE SET
                    algorithm = excluded.algorithm,
                    fingerprint = excluded.fingerprint,
                    last_seen_at = excluded.last_seen_at",
                params![
                    rec.hostname,
                    i64::from(rec.port),
                    rec.algorithm,
                    rec.fingerprint,
                    rec.first_seen_at,
                    rec.last_seen_at,
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn touch_known_host(
        &self,
        hostname: String,
        port: u16,
        now: String,
    ) -> AppResult<()> {
        self.with_conn(move |conn| {
            conn.execute(
                "UPDATE known_hosts SET last_seen_at = ?3 WHERE hostname = ?1 AND port = ?2",
                params![hostname, i64::from(port), now],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn delete_known_host(&self, hostname: String, port: u16) -> AppResult<bool> {
        self.with_conn(move |conn| {
            let affected = conn.execute(
                "DELETE FROM known_hosts WHERE hostname = ?1 AND port = ?2",
                params![hostname, i64::from(port)],
            )?;
            Ok(affected > 0)
        })
        .await
    }

    // --- Snippets ---

    pub async fn list_snippets(&self) -> AppResult<Vec<SnippetRecord>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, command, description, tags, created_at, updated_at
                 FROM snippets ORDER BY name COLLATE NOCASE ASC",
            )?;
            let rows = stmt.query_map([], map_snippet_row)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn get_snippet(&self, id: String) -> AppResult<Option<SnippetRecord>> {
        self.with_conn(move |conn| {
            let s = conn
                .query_row(
                    "SELECT id, name, command, description, tags, created_at, updated_at
                     FROM snippets WHERE id = ?1",
                    params![id],
                    map_snippet_row,
                )
                .optional()?;
            Ok(s)
        })
        .await
    }

    pub async fn insert_snippet(&self, snippet: SnippetRecord) -> AppResult<()> {
        self.with_conn(move |conn| {
            let tags_json = serde_json::to_string(&snippet.tags)?;
            conn.execute(
                "INSERT INTO snippets (id, name, command, description, tags, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    snippet.id,
                    snippet.name,
                    snippet.command,
                    snippet.description,
                    tags_json,
                    snippet.created_at,
                    snippet.updated_at,
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn update_snippet(&self, snippet: SnippetRecord) -> AppResult<bool> {
        self.with_conn(move |conn| {
            let tags_json = serde_json::to_string(&snippet.tags)?;
            let affected = conn.execute(
                "UPDATE snippets SET
                    name = ?2,
                    command = ?3,
                    description = ?4,
                    tags = ?5,
                    updated_at = ?6
                 WHERE id = ?1",
                params![
                    snippet.id,
                    snippet.name,
                    snippet.command,
                    snippet.description,
                    tags_json,
                    snippet.updated_at,
                ],
            )?;
            Ok(affected > 0)
        })
        .await
    }

    pub async fn delete_snippet(&self, id: String) -> AppResult<bool> {
        self.with_conn(move |conn| {
            let affected = conn.execute("DELETE FROM snippets WHERE id = ?1", params![id])?;
            Ok(affected > 0)
        })
        .await
    }

    // --- Host Metrics History (Phase 2) ---

    pub async fn insert_host_metric(
        &self,
        row: crate::db::models::HostMetricInsert,
    ) -> AppResult<()> {
        self.record_metric(row, None).await
    }

    pub(crate) async fn record_metric(
        &self,
        row: crate::db::models::HostMetricInsert,
        receipt: Option<crate::monitor::agent::Receipt>,
    ) -> AppResult<()> {
        self.with_conn(move |conn| {
            let tx=conn.unchecked_transaction()?;
            if let Some(receipt) = receipt {
                receipt.commit(&tx,&row.host_id)?;
            }
            tx.execute(
                "INSERT INTO host_metrics (
                    host_id, sampled_at, cpu_percent, load1, load5, load15,
                    mem_total_kb, mem_used_kb, mem_used_percent,
                    swap_total_kb, swap_used_kb, net_rx_bps, net_tx_bps,
                    disk_max_percent, container_running, container_total, payload_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
                params![
                    row.host_id,
                    row.sampled_at,
                    row.cpu_percent,
                    row.load1,
                    row.load5,
                    row.load15,
                    row.mem_total_kb,
                    row.mem_used_kb,
                    row.mem_used_percent,
                    row.swap_total_kb,
                    row.swap_used_kb,
                    row.net_rx_bps,
                    row.net_tx_bps,
                    row.disk_max_percent,
                    row.container_running,
                    row.container_total,
                    row.payload_json,
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn list_host_metric_payloads(
        &self,
        host_id: String,
        limit: usize,
    ) -> AppResult<Vec<String>> {
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT payload_json FROM host_metrics
                 WHERE host_id = ?1
                 ORDER BY id DESC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![host_id, limit as i64], |r| r.get::<_, String>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out.reverse();
            Ok(out)
        })
        .await
    }

    pub async fn prune_old_metrics(
        &self,
        cutoff_rfc3339: String,
        max_rows_per_host: i64,
    ) -> AppResult<usize> {
        self.with_conn(move |conn| {
            conn.execute(
                "DELETE FROM monitor_incidents WHERE resolved_at < ?1",
                [&cutoff_rfc3339],
            )?;
            // Independent of the much shorter raw snapshot and incident windows.
            conn.execute(
                "DELETE FROM metric_archive WHERE bucket<=unixepoch()-2592000
                 AND unixepoch(sampled_at)<unixepoch()-2592000",
                [],
            )?;
            let mut deleted = conn.execute(
                "DELETE FROM host_metrics WHERE sampled_at < ?1",
                params![cutoff_rfc3339],
            )?;

            // Enforce per-host rolling cap so rapid monitoring never bloats SQLite.
            let mut stmt = conn.prepare("SELECT DISTINCT host_id FROM host_metrics")?;
            let host_ids: Vec<String> = stmt
                .query_map([], |r| r.get(0))?
                .filter_map(Result::ok)
                .collect();
            for hid in host_ids {
                deleted += conn.execute(
                    "DELETE FROM host_metrics
                     WHERE host_id = ?1
                       AND id NOT IN (
                           SELECT id FROM host_metrics
                           WHERE host_id = ?1
                           ORDER BY id DESC
                           LIMIT ?2
                       )",
                    params![hid, max_rows_per_host],
                )?;
            }
            Ok(deleted)
        })
        .await
    }

    // --- AI Global Settings & Providers (Phase 3) ---

    pub async fn get_ai_settings(&self) -> AppResult<Option<AiGlobalSettingsRecord>> {
        self.with_conn(|conn| {
            let rec = conn
                .query_row(
                    "SELECT encrypted_global_proxy_url, updated_at FROM ai_settings WHERE id = 1",
                    [],
                    |row| {
                        Ok(AiGlobalSettingsRecord {
                            encrypted_global_proxy_url: row.get(0)?,
                            updated_at: row.get(1)?,
                        })
                    },
                )
                .optional()?;
            Ok(rec)
        })
        .await
    }

    pub async fn upsert_ai_global_proxy(
        &self,
        encrypted_global_proxy_url: Option<String>,
        updated_at: String,
    ) -> AppResult<()> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO ai_settings (id, encrypted_global_proxy_url, updated_at)
                 VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET
                    encrypted_global_proxy_url = excluded.encrypted_global_proxy_url,
                    updated_at = excluded.updated_at",
                params![encrypted_global_proxy_url, updated_at],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn list_ai_providers(&self) -> AppResult<Vec<AiProviderRecord>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, coalesce(gateway,provider_type), base_url, model, encrypted_api_key,
                        proxy_mode, encrypted_custom_proxy_url, is_default, created_at, updated_at,
                        encrypted_headers, api_version, organization_id, project_id, region,
                        timeout_secs, max_retries, concurrency_limit, rate_limit_rpm, enabled,
                        last_verified_at, last_error
                 FROM ai_providers
                 ORDER BY is_default DESC, enabled DESC, name COLLATE NOCASE ASC",
            )?;
            let rows = stmt.query_map([], map_ai_provider_row)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn get_ai_provider(&self, id: String) -> AppResult<Option<AiProviderRecord>> {
        self.with_conn(move |conn| {
            let rec = conn
                .query_row(
                    "SELECT id, name, coalesce(gateway,provider_type), base_url, model, encrypted_api_key,
                            proxy_mode, encrypted_custom_proxy_url, is_default, created_at, updated_at,
                            encrypted_headers, api_version, organization_id, project_id, region,
                            timeout_secs, max_retries, concurrency_limit, rate_limit_rpm, enabled,
                            last_verified_at, last_error
                     FROM ai_providers WHERE id = ?1",
                    params![id],
                    map_ai_provider_row,
                )
                .optional()?;
            Ok(rec)
        })
        .await
    }

    pub async fn insert_ai_provider(&self, provider: AiProviderRecord) -> AppResult<()> {
        self.with_conn(move |conn| {
            let tx = conn.unchecked_transaction()?;
            if provider.is_default {
                tx.execute("UPDATE ai_providers SET is_default = 0", [])?;
            }
            tx.execute(
                "INSERT INTO ai_providers (
                    id, name, provider_type, base_url, model, encrypted_api_key,
                    proxy_mode, encrypted_custom_proxy_url, is_default, created_at, updated_at, gateway,
                    encrypted_headers, api_version, organization_id, project_id, region,
                    timeout_secs, max_retries, concurrency_limit, rate_limit_rpm, enabled,
                    last_verified_at, last_error
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, CASE WHEN ?3='nexus' THEN 'nexus' END,
                    ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23
                 )",
                params![
                    provider.id,
                    provider.name,
                    provider.provider_type.as_str(),
                    provider.base_url,
                    provider.model,
                    provider.encrypted_api_key,
                    provider.proxy_mode.as_str(),
                    provider.encrypted_custom_proxy_url,
                    i64::from(provider.is_default),
                    provider.created_at,
                    provider.updated_at,
                    provider.encrypted_headers,
                    provider.api_version,
                    provider.organization_id,
                    provider.project_id,
                    provider.region,
                    provider.timeout_secs as i64,
                    i64::from(provider.max_retries),
                    i64::from(provider.concurrency_limit),
                    i64::from(provider.rate_limit_rpm),
                    i64::from(provider.enabled),
                    provider.last_verified_at,
                    provider.last_error,
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn update_ai_provider(&self, provider: AiProviderRecord) -> AppResult<bool> {
        self.with_conn(move |conn| {
            let tx = conn.unchecked_transaction()?;
            if provider.is_default {
                tx.execute("UPDATE ai_providers SET is_default = 0", [])?;
            }
            let affected = tx.execute(
                "UPDATE ai_providers SET
                    name = ?2,
                    provider_type = ?3,
                    gateway = CASE WHEN ?3='nexus' THEN 'nexus' END,
                    base_url = ?4,
                    model = ?5,
                    encrypted_api_key = ?6,
                    proxy_mode = ?7,
                    encrypted_custom_proxy_url = ?8,
                    is_default = ?9,
                    updated_at = ?10,
                    encrypted_headers = ?11,
                    api_version = ?12,
                    organization_id = ?13,
                    project_id = ?14,
                    region = ?15,
                    timeout_secs = ?16,
                    max_retries = ?17,
                    concurrency_limit = ?18,
                    rate_limit_rpm = ?19,
                    enabled = ?20,
                    last_verified_at = ?21,
                    last_error = ?22
                 WHERE id = ?1",
                params![
                    provider.id,
                    provider.name,
                    provider.provider_type.as_str(),
                    provider.base_url,
                    provider.model,
                    provider.encrypted_api_key,
                    provider.proxy_mode.as_str(),
                    provider.encrypted_custom_proxy_url,
                    i64::from(provider.is_default),
                    provider.updated_at,
                    provider.encrypted_headers,
                    provider.api_version,
                    provider.organization_id,
                    provider.project_id,
                    provider.region,
                    provider.timeout_secs as i64,
                    i64::from(provider.max_retries),
                    i64::from(provider.concurrency_limit),
                    i64::from(provider.rate_limit_rpm),
                    i64::from(provider.enabled),
                    provider.last_verified_at,
                    provider.last_error,
                ],
            )?;
            tx.commit()?;
            Ok(affected > 0)
        })
        .await
    }

    pub async fn delete_ai_provider(&self, id: String) -> AppResult<bool> {
        self.with_conn(move |conn| {
            let affected = conn.execute("DELETE FROM ai_providers WHERE id = ?1", params![id])?;
            Ok(affected > 0)
        })
        .await
    }

    // --- L1 Action Proposals ---

    pub async fn get_action_proposal(&self, id: String) -> AppResult<Option<ActionProposalRecord>> {
        self.with_conn(move |conn| {
            let rec = conn
                .query_row(
                    "SELECT id, host_id, provider_id, title, reason, action_kind, command,
                            target_path, config_diff, new_file_content, risk_level, rollback_plan,
                            status, exit_code, output_log, created_at, decided_at, completed_at
                     FROM ai_action_proposals WHERE id = ?1",
                    params![id],
                    map_proposal_row,
                )
                .optional()?;
            Ok(rec)
        })
        .await
    }

    pub async fn insert_audit_log(&self, entry: NewAuditLog) -> AppResult<i64> {
        self.with_conn(move |conn| {
            let now = Utc::now().to_rfc3339();
            conn.prepare_cached("INSERT INTO audit_logs (timestamp, category, host_id, host_name, action, summary, status, details_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)")?.execute(
                params![
                    now,
                    entry.category,
                    entry.host_id,
                    entry.host_name,
                    entry.action,
                    entry.summary,
                    entry.status,
                    entry.details_json,
                ],
            )?;
            Ok(conn.last_insert_rowid())
        })
        .await
    }

    pub async fn list_audit_logs(
        &self,
        host_id: Option<String>,
        limit: usize,
    ) -> AppResult<Vec<AuditLogRecord>> {
        self.with_conn(move |conn| {
            let mut out = Vec::new();
            if let Some(hid) = host_id {
                let mut stmt = conn.prepare(
                    "SELECT id, timestamp, category, host_id, host_name, action, summary, status, details_json
                     FROM audit_logs
                     WHERE host_id = ?1
                     ORDER BY id DESC
                     LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![hid, limit as i64], map_audit_row)?;
                for row in rows {
                    out.push(row?);
                }
            } else {
                let mut stmt = conn.prepare(
                    "SELECT id, timestamp, category, host_id, host_name, action, summary, status, details_json
                     FROM audit_logs
                     ORDER BY id DESC
                     LIMIT ?1",
                )?;
                let rows = stmt.query_map(params![limit as i64], map_audit_row)?;
                for row in rows {
                    out.push(row?);
                }
            }
            Ok(out)
        })
        .await
    }

    // --- AI Persistent Chat Sessions & Messages ---

    pub async fn list_ai_sessions(
        &self,
        limit: usize,
        owner: String,
    ) -> AppResult<Vec<AiChatSessionRecord>> {
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT s.id, s.title, s.scope_mode, s.host_ids_json, s.provider_id, s.model,
                        s.watch_enabled, s.watch_interval_secs, s.created_at, s.updated_at,
                        (SELECT COUNT(*) FROM ai_messages m WHERE m.session_id = s.id) AS msg_cnt,
                        (SELECT m.content FROM ai_messages m WHERE m.session_id = s.id ORDER BY m.created_at DESC LIMIT 1) AS last_preview
                 FROM ai_sessions s WHERE s.owner=?2
                 ORDER BY s.updated_at DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit as i64,owner], map_ai_session_row)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn get_ai_session(&self, id: String) -> AppResult<Option<AiChatSessionRecord>> {
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT s.id, s.title, s.scope_mode, s.host_ids_json, s.provider_id, s.model,
                        s.watch_enabled, s.watch_interval_secs, s.created_at, s.updated_at,
                        (SELECT COUNT(*) FROM ai_messages m WHERE m.session_id = s.id) AS msg_cnt,
                        (SELECT m.content FROM ai_messages m WHERE m.session_id = s.id ORDER BY m.created_at DESC LIMIT 1) AS last_preview
                 FROM ai_sessions s
                 WHERE s.id = ?1",
            )?;
            Ok(stmt
                .query_row(params![id], map_ai_session_row)
                .optional()?)
        })
        .await
    }

    pub async fn create_ai_session(
        &self,
        rec: AiChatSessionRecord,
        owner: String,
    ) -> AppResult<()> {
        self.with_conn(move |conn| {
            let host_ids_json =
                serde_json::to_string(&rec.host_ids).unwrap_or_else(|_| "[]".to_string());
            conn.execute(
                "INSERT INTO ai_sessions
                    (id, title, scope_mode, host_ids_json, provider_id, model,
                     watch_enabled, watch_interval_secs, created_at, updated_at,owner)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,?11)",
                params![
                    rec.id,
                    rec.title,
                    rec.scope_mode,
                    host_ids_json,
                    rec.provider_id,
                    rec.model,
                    i64::from(rec.watch_enabled),
                    rec.watch_interval_secs as i64,
                    rec.created_at,
                    rec.updated_at,
                    owner,
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn update_ai_session(&self, rec: AiChatSessionRecord) -> AppResult<bool> {
        self.with_conn(move |conn| {
            let host_ids_json =
                serde_json::to_string(&rec.host_ids).unwrap_or_else(|_| "[]".to_string());
            let changed = conn.execute(
                "UPDATE ai_sessions
                 SET title = ?2, scope_mode = ?3, host_ids_json = ?4, provider_id = ?5,
                     model = ?6, watch_enabled = ?7, watch_interval_secs = ?8, updated_at = ?9
                 WHERE id = ?1",
                params![
                    rec.id,
                    rec.title,
                    rec.scope_mode,
                    host_ids_json,
                    rec.provider_id,
                    rec.model,
                    i64::from(rec.watch_enabled),
                    rec.watch_interval_secs as i64,
                    rec.updated_at,
                ],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    pub async fn delete_ai_session(&self, id: String) -> AppResult<bool> {
        self.with_conn(move |conn| {
            let deleted = conn.execute("DELETE FROM ai_sessions WHERE id = ?1", params![id])?;
            Ok(deleted > 0)
        })
        .await
    }

    pub async fn list_ai_messages(
        &self,
        session_id: String,
    ) -> AppResult<Vec<AiChatMessageRecord>> {
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, role, content, tools_json, proposal_ids_json, error, model, created_at,
                     (SELECT json_group_array(json_object('id', f.id, 'name', f.name, 'mime', f.mime, 'size', f.size))
                      FROM ai_files f WHERE f.message_id=ai_messages.id)
                 FROM ai_messages
                 WHERE session_id = ?1
                 ORDER BY created_at ASC, rowid ASC",
            )?;
            let rows = stmt.query_map(params![session_id], map_ai_message_row)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn save_turn(
        &self,
        msg: AiChatMessageRecord,
        task: (String, String, String, String, String),
    ) -> AppResult<()> {
        self.with_conn(move |conn| {
            let tools_json =
                serde_json::to_string(&msg.tools).unwrap_or_else(|_| "[]".to_string());
            let proposal_ids_json =
                serde_json::to_string(&msg.proposal_ids).unwrap_or_else(|_| "[]".to_string());
            let tx = conn.unchecked_transaction()?;
            tx.execute(
                "INSERT INTO ai_messages
                    (id, session_id, role, content, tools_json, proposal_ids_json, error, model, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    msg.id,
                    msg.session_id,
                    msg.role,
                    msg.content,
                    tools_json,
                    proposal_ids_json,
                    msg.error,
                    msg.model,
                    msg.created_at,
                ],
            )?;
            let (id,provider,model,actor,data)=task;
                if tx.execute("INSERT OR IGNORE INTO ai_tasks(id,session_id,user_message,provider,model,actor,status,payload) VALUES(?,?,?,?,?,?,'queued',?)",params![id,msg.session_id,msg.id,provider,model,actor,data])?!=1{return Err(AppError::Conflict("该会话已有任务，请先在任务列表中继续或结束".into()))}
            for file in msg.attachments {
                tx.execute("INSERT INTO ai_files (id,message_id,name,mime,size,encrypted_data) VALUES (?1,?2,?3,?4,?5,?6)",
                    params![file.id, msg.id, file.name, file.mime, file.size, file.encrypted_data])?;
            }
            tx.execute(
                "UPDATE ai_sessions SET updated_at = ?2 WHERE id = ?1",
                params![msg.session_id, msg.created_at],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
}

fn map_host_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<HostRecord> {
    let auth_raw: String = row.get(5)?;
    let auth_type = AuthType::parse(&auth_raw).unwrap_or(AuthType::Password);
    let tags_raw: String = row.get(10)?;
    let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
    let port_i64: i64 = row.get(3)?;
    Ok(HostRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        hostname: row.get(2)?,
        port: u16::try_from(port_i64).unwrap_or(22),
        username: row.get(4)?,
        auth_type,
        encrypted_password: row.get(6)?,
        encrypted_private_key: row.get(7)?,
        encrypted_passphrase: row.get(8)?,
        jump_host_id: row.get(9)?,
        tags,
        notes: row.get(11)?,
        created_at: row.get(12)?,
        updated_at: row.get(13)?,
    })
}

fn map_known_host_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<KnownHostRecord> {
    let port_i64: i64 = row.get(1)?;
    Ok(KnownHostRecord {
        hostname: row.get(0)?,
        port: u16::try_from(port_i64).unwrap_or(22),
        algorithm: row.get(2)?,
        fingerprint: row.get(3)?,
        first_seen_at: row.get(4)?,
        last_seen_at: row.get(5)?,
    })
}

fn map_snippet_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SnippetRecord> {
    let tags_raw: String = row.get(4)?;
    let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
    Ok(SnippetRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        command: row.get(2)?,
        description: row.get(3)?,
        tags,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
    })
}

fn map_ai_provider_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AiProviderRecord> {
    let pt_raw: String = row.get(2)?;
    let pm_raw: String = row.get(6)?;
    let is_default_i: i64 = row.get(8)?;
    let timeout_secs: i64 = row.get(16).unwrap_or(120);
    let max_retries: i64 = row.get(17).unwrap_or(2);
    let concurrency_limit: i64 = row.get(18).unwrap_or(4);
    let rate_limit_rpm: i64 = row.get(19).unwrap_or(0);
    let enabled_i: i64 = row.get(20).unwrap_or(1);
    Ok(AiProviderRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        provider_type: ProviderType::parse(&pt_raw).unwrap_or(ProviderType::Openai),
        base_url: row.get(3)?,
        model: row.get(4)?,
        encrypted_api_key: row.get(5)?,
        proxy_mode: ProxyMode::parse(&pm_raw).unwrap_or(ProxyMode::Global),
        encrypted_custom_proxy_url: row.get(7)?,
        is_default: is_default_i != 0,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
        encrypted_headers: row.get(11)?,
        api_version: row.get(12)?,
        organization_id: row.get(13)?,
        project_id: row.get(14)?,
        region: row.get(15)?,
        timeout_secs: timeout_secs.clamp(5, 600) as u64,
        max_retries: max_retries.clamp(0, 6) as u32,
        concurrency_limit: concurrency_limit.clamp(1, 32) as u32,
        rate_limit_rpm: rate_limit_rpm.clamp(0, 10_000) as u32,
        enabled: enabled_i != 0,
        last_verified_at: row.get(21)?,
        last_error: row.get(22)?,
    })
}

fn map_proposal_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ActionProposalRecord> {
    let kind_raw: String = row.get(5)?;
    let risk_raw: String = row.get(10)?;
    let status_raw: String = row.get(12)?;
    Ok(ActionProposalRecord {
        id: row.get(0)?,
        host_id: row.get(1)?,
        provider_id: row.get(2)?,
        title: row.get(3)?,
        reason: row.get(4)?,
        action_kind: ActionKind::parse(&kind_raw).unwrap_or(ActionKind::ShellCommand),
        command: row.get(6)?,
        target_path: row.get(7)?,
        config_diff: row.get(8)?,
        new_file_content: row.get(9)?,
        risk_level: RiskLevel::parse(&risk_raw).unwrap_or(RiskLevel::Medium),
        rollback_plan: row.get(11)?,
        status: ProposalStatus::parse(&status_raw).unwrap_or(ProposalStatus::Pending),
        exit_code: row.get(13)?,
        output_log: row.get(14)?,
        created_at: row.get(15)?,
        decided_at: row.get(16)?,
        completed_at: row.get(17)?,
    })
}

pub(crate) fn map_audit_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditLogRecord> {
    Ok(AuditLogRecord {
        id: row.get(0)?,
        timestamp: row.get(1)?,
        category: row.get(2)?,
        host_id: row.get(3)?,
        host_name: row.get(4)?,
        action: row.get(5)?,
        summary: row.get(6)?,
        status: row.get(7)?,
        details_json: row.get(8)?,
    })
}

fn map_ai_session_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AiChatSessionRecord> {
    let host_ids_raw: String = row.get(3)?;
    let host_ids: Vec<String> = serde_json::from_str(&host_ids_raw).unwrap_or_default();
    let watch_enabled_i: i64 = row.get(6)?;
    let watch_interval_i: i64 = row.get(7)?;
    let last_preview_raw: Option<String> = row.get(11)?;
    let last_message_preview = last_preview_raw
        .map(|s| s.trim().chars().take(90).collect::<String>())
        .filter(|s| !s.is_empty());
    Ok(AiChatSessionRecord {
        id: row.get(0)?,
        title: row.get(1)?,
        scope_mode: row.get(2)?,
        host_ids,
        provider_id: row.get(4)?,
        model: row.get(5)?,
        watch_enabled: watch_enabled_i != 0,
        watch_interval_secs: u64::try_from(watch_interval_i).unwrap_or(30),
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
        message_count: row.get(10)?,
        last_message_preview,
    })
}

fn map_ai_message_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AiChatMessageRecord> {
    let tools_raw: String = row.get(4)?;
    let tools: serde_json::Value =
        serde_json::from_str(&tools_raw).unwrap_or_else(|_| serde_json::json!([]));
    let proposal_ids_raw: String = row.get(5)?;
    let proposal_ids: Vec<String> = serde_json::from_str(&proposal_ids_raw).unwrap_or_default();
    Ok(AiChatMessageRecord {
        id: row.get(0)?,
        session_id: row.get(1)?,
        role: row.get(2)?,
        content: row.get(3)?,
        tools,
        attachments: serde_json::from_str(&row.get::<_, String>(9)?).unwrap_or_default(),
        proposal_ids,
        error: row.get(6)?,
        model: row.get(7)?,
        created_at: row.get(8)?,
    })
}
