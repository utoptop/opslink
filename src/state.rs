use std::sync::Arc;

use crate::ai::shadowsocks::SsTunnelManager;
use crate::config::Config;
use crate::db::Database;
use crate::monitor::MonitorEngine;
use crate::security::vault::VaultManager;
use crate::ssh::{CollabTerminalHub, DiagSessionManager, SshPool};

#[derive(Clone)]
pub struct AppState {
    pub(crate) control_streams: Arc<tokio::sync::Semaphore>,
    pub(crate) workspace_limits: Arc<crate::api::workspaces::Limits>,
    pub(crate) client_traffic: Arc<crate::api::client_api::Traffic>,
    pub(crate) unattended: Arc<crate::security::unattended::Pools>,
    pub(crate) service: Arc<tokio::sync::OnceCell<VaultManager>>,
    pub(crate) github: Arc<crate::api::projects::GithubState>,
    pub(crate) logins: Arc<crate::api::auth::LoginChallenges>,
    pub(crate) runs: Arc<crate::api::runs::Runs>,
    pub(crate) jobs: Arc<crate::api::ops::Jobs>,
    pub config: Arc<Config>,
    pub db: Database,
    pub vault: Arc<VaultManager>,
    pub ssh_pool: Arc<SshPool>,
    pub diag_sessions: Arc<DiagSessionManager>,
    pub(crate) terminal_links: Arc<crate::api::terminal::TerminalLinks>,
    pub collab_terminals: Arc<CollabTerminalHub>,
    pub monitor: Arc<MonitorEngine>,
    pub ss_tunnels: Arc<SsTunnelManager>,
}

impl AppState {
    pub fn new(config: Config, db: Database) -> Self {
        let vault = Arc::new(VaultManager::new(config.vault_idle_timeout_secs));
        let ssh_pool = Arc::new(SshPool::new());
        let diag_sessions = Arc::new(DiagSessionManager::new());
        let collab_terminals = Arc::new(CollabTerminalHub::new());
        let monitor = Arc::new(MonitorEngine::new());
        let ss_tunnels = Arc::new(SsTunnelManager::new());
        Self {
            control_streams: Arc::new(tokio::sync::Semaphore::new(32)),
            client_traffic: Default::default(),
            workspace_limits: Default::default(),
            unattended: Default::default(),
            service: Default::default(),
            github: Default::default(),
            logins: Default::default(),
            runs: Default::default(),
            jobs: Default::default(),
            config: Arc::new(config),
            db,
            vault,
            ssh_pool,
            diag_sessions,
            terminal_links: Default::default(),
            collab_terminals,
            monitor,
            ss_tunnels,
        }
    }
}
