use std::time::Duration;

use chrono::Utc;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use aegis_ssh::build_router;
use aegis_ssh::config::{self, Config};
use aegis_ssh::db::Database;
use aegis_ssh::monitor::MonitorEngine;
use aegis_ssh::state::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args: Vec<_> = std::env::args().collect();
    if args.len() == 2 && matches!(args[1].as_str(), "--version" | "-V") {
        println!(
            "OpsLink {} {}",
            env!("CARGO_PKG_VERSION"),
            option_env!("OPSLINK_REVISION").unwrap_or("unversioned")
        );
        return Ok(());
    }
    if args.len() == 2 && matches!(args[1].as_str(), "--help" | "-h") {
        println!(
            "OpsLink {}\nUsage: aegis-ssh [--config <path>] [command]\n  --check-config | --healthcheck | --version | --help\n  --verify-audit <pages.jsonl> <checkpoint>\n  --restore <snapshot.ops> <new.db> | --import-sqlite\n  --recover-admin",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    config::initialize(&mut args)?;
    match args.get(1).map(String::as_str) {
        None => {}
        Some("--check-config" | "--healthcheck" | "--recover-admin" | "--import-sqlite")
            if args.len() == 2 => {}
        Some("--verify-audit" | "--restore") => {}
        _ => anyhow::bail!("Unknown command or invalid argument count. Run --help."),
    }
    if args.get(1).is_some_and(|v| v == "--check-config") {
        anyhow::ensure!(config::file_loaded(), "No opslink.toml found");
        println!("OpsLink configuration OK");
        return Ok(());
    }
    if args.get(1).is_some_and(|v| v == "--verify-audit") {
        anyhow::ensure!(
            args.len() == 4,
            "--verify-audit <pages.jsonl> <trusted-checkpoint>"
        );
        let count = aegis_ssh::api::workspaces::verify_archive(args[2].as_ref(), &args[3])?;
        println!("Verified {count} audit records");
        return Ok(());
    }
    if args.get(1).is_some_and(|v| v == "--restore") {
        anyhow::ensure!(args.len() == 4, "--restore <snapshot.ops> <new.db>");
        aegis_ssh::backup::restore(args[2].as_ref(), args[3].as_ref())?;
        return Ok(());
    }
    if args.get(1).is_some_and(|s| s == "--healthcheck") {
        return run_healthcheck().await;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            config::value("RUST_LOG")
                .ok()
                .and_then(|s| EnvFilter::try_new(s).ok())
                .unwrap_or_else(|| EnvFilter::new("aegis_ssh=info,tower_http=info")),
        )
        .init();

    let config = Config::from_env();
    let db_path = config.db_path();
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Keep the descriptor for the service lifetime. The PostgreSQL store
    // additionally protects its primary with a database advisory lock.
    let _writer = if !matches!(
        config::value("OPSLINK_DATABASE_ENGINE").as_deref(),
        Ok("postgres" | "postgresql")
    ) {
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(db_path.with_extension("writer.lock"))?;
        lock.try_lock().map_err(|_| {
            anyhow::anyhow!("OpsLink database directory is already in use or cannot be locked")
        })?;
        Some(lock)
    } else {
        None
    };
    let import = args.get(1).is_some_and(|s| s == "--import-sqlite");
    let db = match config::value("OPSLINK_DATABASE_ENGINE")
        .as_deref()
        .unwrap_or("sqlite")
    {
        "postgres" | "postgresql" => {
            let db =
                Database::open_postgres(db_path, config::value("OPSLINK_DATABASE_URL")?, import)
                    .await?;
            tracing::info!("PostgreSQL primary initialized");
            if import {
                println!("SQLite import committed to PostgreSQL. Source retained.");
                return Ok(());
            }
            db
        }
        "sqlite" => {
            anyhow::ensure!(!import, "--import-sqlite requires PostgreSQL");
            if let Some(snapshot) = aegis_ssh::backup::before_upgrade(&db_path)? {
                tracing::info!(path = %snapshot.display(), "Verified pre-upgrade backup");
            }
            let db = Database::open(&db_path)?;
            let journal = db.journal_mode().await?;
            tracing::info!(db = %db_path.display(), journal_mode = %journal, "SQLite database initialized");
            db
        }
        _ => anyhow::bail!("Invalid database engine"),
    };

    let state = AppState::new(config.clone(), db);

    if args.get(1).is_some_and(|v| v == "--recover-admin") {
        let request = serde_json::from_reader(std::io::stdin().lock())?;
        aegis_ssh::security::wrap::reset(&state, request).await?;
        println!("Recovery complete. Sign in and rotate recovery codes.");
        return Ok(());
    }

    aegis_ssh::security::proxy::load_from_db(&state).await?;
    aegis_ssh::api::client_api::reconcile(&state.db).await?;
    aegis_ssh::api::projects::reconcile(&state.db).await?;
    aegis_ssh::api::postgres_service::reconcile(&state.db).await?;
    aegis_ssh::api::runs::recover(&state).await?;
    aegis_ssh::api::workspaces::worker(state.clone()).await?;
    aegis_ssh::api::runs::worker(state.clone());
    aegis_ssh::api::github_events::spawn(state.clone());
    aegis_ssh::api::github_sync::spawn(state.clone());
    // Background low-frequency host & Docker metric collector (15-30s + rolling cleanup).
    MonitorEngine::spawn_background_scheduler(state.clone());
    aegis_ssh::api::ops::spawn(state.clone()).await?;

    // Background housekeeping: enforce vault idle auto-lock and prune expired sessions.
    let reaper_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15));
        loop {
            interval.tick().await;
            aegis_ssh::security::unattended::housekeeping(&reaper_state).await;
            // A different request may have already evicted the idle key.
            if !reaper_state.vault.is_unlocked().await {
                reaper_state.ssh_pool.disconnect_all().await;
                reaper_state.ss_tunnels.shutdown_all().await;
            }
            let _ = reaper_state
                .db
                .prune_expired_sessions(Utc::now().to_rfc3339())
                .await;
        }
    });

    let router = build_router(state.clone());
    let listener = TcpListener::bind(&config.bind_addr).await?;
    tracing::info!(addr = %config.bind_addr, "AegisSSH server listening");

    let db = state.db.clone();
    let serve = axum::serve(listener, router).with_graceful_shutdown(shutdown_signal(state));
    tokio::select! {
        result=serve.into_future()=>result?,
        _=async {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if db.with_conn(|_|Ok(())).await.is_err(){break;}
            }
        }, if db.is_postgres()=>anyhow::bail!("PostgreSQL writer unavailable. Restart to rebuild working data"),
    }

    Ok(())
}

async fn shutdown_signal(state: AppState) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("shutdown signal received; closing SSH pool and locking vault");
    state.ssh_pool.disconnect_all().await;
    state.vault.lock().await;
}

async fn run_healthcheck() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let bind = config::value("AEGIS_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
    let port = bind.rsplit(':').next().unwrap_or("8080");
    let addr = format!("127.0.0.1:{port}");
    let mut stream = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(&addr),
    )
    .await??;
    stream
        .write_all(b"GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await??;
    let head = String::from_utf8_lossy(&buf[..n]);
    if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
        Ok(())
    } else {
        anyhow::bail!("unhealthy response: {head}")
    }
}
