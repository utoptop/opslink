pub mod ai;
mod approval;
pub(crate) mod control;
pub mod auth;
pub mod catalog;
pub mod client_api;
pub mod compose;
mod engine;
pub mod gateway;
pub mod hosts;
pub mod monitor;
pub mod ops;
pub mod postgres_service;
pub mod github_events;
pub mod github_sync;
pub mod projects;
pub mod routing;
pub mod runs;
pub mod sftp;
pub mod snippets;
pub mod terminal;
mod usage;
pub mod workspaces;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post, put};

use crate::state::AppState;

pub fn api_router() -> Router<AppState> {
    let upload_route = Router::new()
        .route("/hosts/{id}/sftp/upload", post(sftp::sftp_upload))
        .route("/ai/assets", post(gateway::upload_asset))
        .layer(DefaultBodyLimit::max(24 * 1024 * 1024));

    Router::new()
        .route("/health", get(health))
        .merge(control::routes())
        // Auth & Vault lifecycle
        .merge(auth::routes())
        .merge(client_api::routes())
        .merge(ops::routes())
        .merge(projects::routes())
        .merge(github_events::routes())
        .merge(github_sync::routes())
        .merge(postgres_service::routes())
        .merge(catalog::routes())
        .route("/agent/installations", get(crate::monitor::install::list))
        .route("/agent/push", post(crate::monitor::agent::push))
        .route("/hosts/{id}/agent", post(crate::monitor::agent::manage))
        .route(
            "/auth/users",
            get(crate::security::identity::users).post(crate::security::identity::manage),
        )
        .route("/hosts/{id}/compose", post(compose::manage))
        .route(
            "/hosts/{id}/collector",
            post(crate::monitor::service::manage),
        )
        .route("/auth/profile", post(crate::security::identity::profile))
        .route("/auth/status", get(auth::status))
        .route("/auth/setup", post(auth::setup))
        .route("/auth/login", post(auth::login))
        .route("/auth/unlock", post(auth::login))
        .route("/auth/recovery", post(crate::security::wrap::issue))
        .route("/auth/recover", post(crate::security::wrap::recover))
        .route("/auth/lock", post(auth::lock))
        .route("/auth/logout", post(auth::logout))
        // Host inventory & SSH pool controls
        .route("/hosts", get(hosts::list_hosts).post(hosts::create_host))
        .route(
            "/hosts/{id}",
            get(hosts::get_host)
                .put(hosts::update_host)
                .delete(hosts::delete_host),
        )
        .route("/hosts/{id}/test", post(hosts::test_host))
        .route("/hosts/{id}/disconnect", post(hosts::disconnect_host))
        .route("/hosts/{id}/trust-key", post(hosts::trust_host_key))
        .route("/hosts/{id}/known-host", delete(hosts::clear_known_host))
        // SFTP file management (connection-level reused russh-sftp session)
        .route("/hosts/{id}/sftp/list", get(sftp::sftp_list))
        .route("/hosts/{id}/sftp/read", get(sftp::sftp_read))
        .route("/hosts/{id}/sftp/write", put(sftp::sftp_write))
        .route("/hosts/{id}/sftp/download", get(sftp::sftp_download))
        .route("/hosts/{id}/sftp/mkdir", post(sftp::sftp_mkdir))
        .route("/hosts/{id}/sftp/rename", post(sftp::sftp_rename))
        .route("/hosts/{id}/sftp/chmod", post(sftp::sftp_chmod))
        .route("/hosts/{id}/sftp/entry", delete(sftp::sftp_delete))
        .route("/sftp/transfer", post(sftp::sftp_transfer))
        // Agentless host & Docker monitoring
        .route("/monitor/incidents", get(crate::monitor::alerts::list))
        .route("/monitor/fleet", get(monitor::fleet_summary))
        .route("/monitor/fleet/history", get(monitor::fleet_history))
        .route("/hosts/{id}/metrics/latest", get(monitor::latest_metrics))
        .route("/hosts/{id}/metrics/history", get(monitor::metrics_history))
        .route("/hosts/{id}/metrics/summary", get(monitor::metrics_summary))
        .route("/hosts/{id}/metrics/policy", get(crate::monitor::policy::get).put(crate::monitor::policy::save))
        .route(
            "/hosts/{id}/docker/containers/{container_id}/inspect",
            get(monitor::docker_inspect),
        )
        .route(
            "/hosts/{id}/docker/containers/{container_id}/action",
            post(monitor::docker_action),
        )
        .route(
            "/settings/proxy",
            get(crate::security::proxy::get_settings)
                .put(crate::security::proxy::update_settings),
        )
        .route(
            "/settings/proxy/test",
            post(crate::security::proxy::test_settings),
        )
        // AI Proxy, Providers, Streaming Copilot, L1 Proposals & Audit Logs
        .route(
            "/ai/settings",
            get(ai::get_ai_settings).put(ai::update_ai_settings),
        )
        .route("/ai/proxy/test", post(ai::test_proxy))
        .route("/ai/proxy/subscription", post(ai::parse_proxy_subscription))
        .route("/ai/routes", get(routing::get).put(routing::save))
        .route("/ai/models/detect", post(ai::detect))
        .route("/ai/models/discover", post(ai::discover_models))
        .route(
            "/ai/providers",
            get(ai::list_providers).post(ai::create_provider),
        )
        .route(
            "/ai/providers/{id}",
            put(ai::update_provider).delete(ai::delete_provider),
        )
        .route("/ai/providers/{id}/nexus", get(ai::nexus_read))
        .route("/ai/providers/{id}/test", post(ai::test_provider))
        .route(
            "/ai/sessions",
            get(ai::list_ai_sessions).post(ai::create_ai_session),
        )
        .route(
            "/ai/sessions/{id}",
            get(ai::get_ai_session)
                .put(ai::update_ai_session)
                .delete(ai::delete_ai_session),
        )
        .route("/ai/files/{id}", get(crate::ai::attachments::download))
        .route(
            "/ai/permissions",
            get(ai::list_ai_permissions).put(ai::set_ai_permission),
        )
        .route("/ai/copilot/status", get(ai::copilot_status))
        .route(
            "/ai/ssh-sessions/{session_id}",
            delete(ai::close_ssh_diag_session),
        )
        .route("/terminals/shared", get(terminal::list_shared_terminals))
        .route(
            "/terminals/{terminal_id}/share",
            post(terminal::set_terminal_share),
        )
        .route(
            "/terminals/{terminal_id}/control",
            post(terminal::set_terminal_control),
        )
        .route(
            "/terminals/{terminal_id}/send",
            post(terminal::send_terminal_input),
        )
        .route(
            "/terminals/{terminal_id}/tail",
            get(terminal::read_terminal_tail),
        )
        // AI Copilot 2.0: Gateway, Models, Capabilities, Assets, Images, Budgets, Routing, MCP, Prompts & Preferences
        .route("/ai/gateway/catalog", get(gateway::get_catalog))
        .route(
            "/ai/models",
            get(gateway::list_models).post(gateway::upsert_model),
        )
        .route(
            "/ai/models/{id}",
            put(gateway::update_model).delete(gateway::delete_model),
        )
        .route(
            "/ai/models/{id}/capabilities",
            put(gateway::override_model_capabilities),
        )
        .route("/ai/models/{id}/pricing", put(gateway::set_model_pricing))
        .route(
            "/ai/providers/{id}/sync-models",
            post(gateway::sync_provider_models),
        )
        .route("/ai/assets", get(gateway::list_assets))
        .route("/ai/assets/{id}/content", get(gateway::download_asset))
        .route("/ai/assets/{id}", delete(gateway::delete_asset))
        .route(
            "/ai/images/tasks",
            get(gateway::list_image_tasks).post(gateway::create_image_task),
        )
        .route("/ai/images/tasks/{id}", get(gateway::get_image_task))
        .route(
            "/ai/images/tasks/{id}/cancel",
            post(gateway::cancel_image_task),
        )
        .route(
            "/ai/budgets",
            get(gateway::list_budgets).put(gateway::upsert_budget),
        )
        .route(
            "/ai/routing/scenarios",
            get(gateway::list_scenario_routes).put(gateway::upsert_scenario_route),
        )
        .route("/ai/tools", get(gateway::list_tools_registry))
        .route(
            "/ai/mcp/servers",
            get(gateway::list_mcp_servers).post(gateway::create_mcp_server),
        )
        .route(
            "/ai/mcp/servers/{id}",
            put(gateway::update_mcp_server).delete(gateway::delete_mcp_server),
        )
        .route("/ai/mcp/servers/{id}/test", post(gateway::test_mcp_server))
        .route(
            "/ai/prompts",
            get(gateway::list_prompts).post(gateway::upsert_prompt),
        )
        .route("/ai/prompts/{id}/restore", post(gateway::restore_prompt))
        .route(
            "/ai/preferences",
            get(gateway::get_preferences).put(gateway::update_preferences),
        )
        .route(
            "/ai/security/lan-allowlist",
            get(gateway::get_lan_allowlist).put(gateway::save_lan_allowlist),
        )
        .route("/ai/request-logs", get(gateway::list_request_logs))
        .route("/ai/sessions/{id}/compact", post(gateway::compact_session))
        .route("/ai/sessions/{id}/branch", post(gateway::branch_session))
        .route("/ai/usage", get(usage::dashboard))
        .route("/ai/tasks", get(runs::tasks))
        .route("/ai/tasks/{id}", get(runs::detail).post(runs::action))
        .route("/ai/tasks/{id}/events", get(runs::events))
        .route("/ai/runs", get(runs::list))
        .route("/ai/sessions/{id}/stop", post(runs::stop))
        .route("/ai/chat", post(ai::ai_chat_stream))
        .route("/ai/proposals", get(ai::list_proposals))
        .route(
            "/ai/proposals/{id}/approve",
            post(ai::approve_proposal_stream),
        )
        .route("/ai/proposals/{id}/reject", post(ai::reject_proposal))
        .route("/audit", get(ai::list_audit_logs))
        // Command snippets
        .route(
            "/snippets",
            get(snippets::list_snippets).post(snippets::create_snippet),
        )
        .route(
            "/snippets/{id}",
            put(snippets::update_snippet).delete(snippets::delete_snippet),
        )
        // WebSocket PTY terminal, 2s live monitor stream, and docker logs -f stream
        .route("/ws/terminal/{host_id}", get(terminal::ws_terminal))
        .route("/ws/monitor/{host_id}", get(monitor::ws_monitor))
        .route(
            "/ws/docker/{host_id}/logs/{container_id}",
            get(monitor::ws_docker_logs),
        )
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .merge(upload_route)
        .merge(workspaces::iam::routes())
        .nest("/workspaces", workspaces::routes())
}

async fn health() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({
        "status": "ok",
        "service": "aegis-ssh",
        "version": env!("CARGO_PKG_VERSION"),
        "revision": option_env!("OPSLINK_REVISION").unwrap_or("unversioned"),
    }))
}
