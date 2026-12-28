//! Unified Access Center (OpsLink 3.1.0).
//! Single source of truth for Access Keys (`olk_` & legacy `ows_`), per-key run modes
//! (`unattended` vs `manual`), atomic SSH + cloud delegation, guardrails, and dry-run simulation.
use super::*;
use crate::api::workspaces::{
    iam_check, integrations::{cloud_owner, require_github_binding, require_github_owner, require_key_github_binding},
};
use crate::{
    api::workspaces::load_account_for_sealing,
    db::models::HostRecord,
    security::unattended,
};
use axum::routing::{get, post, put};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/access-center/overview", get(overview))
        .route("/access-center/keys", post(create_key))
        .route("/access-center/keys/{kind}/{id}", put(update_key))
        .route("/access-center/keys/{kind}/{id}/action", post(key_action))
        .route("/access-center/dry-run", post(dry_run))
        .route(
            "/access-center/hosts/probe-fingerprints",
            post(probe_fingerprints),
        )
        .route(
            "/access-center/hosts/confirm-fingerprints",
            post(confirm_fingerprints),
        )
        .route("/access-center/cloud-reseal", post(reseal_cloud_account))
        .route("/access-center/github-reseal", post(reseal_github_account))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum GuardrailPolicy {
    Allow,
    Approval,
    Deny,
}

impl GuardrailPolicy {
    pub(super) fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Approval => "approval",
            Self::Deny => "deny",
        }
    }
}

fn default_approval() -> GuardrailPolicy {
    GuardrailPolicy::Approval
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Guardrails {
    #[serde(default = "default_approval")]
    pub delete_cloud: GuardrailPolicy,
    #[serde(default = "default_approval")]
    pub force_container: GuardrailPolicy,
    #[serde(default = "default_approval")]
    pub dangerous_shell: GuardrailPolicy,
}

impl Default for Guardrails {
    fn default() -> Self {
        Self {
            delete_cloud: GuardrailPolicy::Approval,
            force_container: GuardrailPolicy::Approval,
            dangerous_shell: GuardrailPolicy::Approval,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct HostRoleConfig {
    pub preset: String, // "readonly" | "standard" | "full" | "custom"
    #[serde(default)]
    pub tools: Vec<String>,
}

#[derive(Clone, Debug)]
pub(super) struct KeyProfile {
    pub has_profile: bool,
    pub workspace_id: String,
    pub note: String,
    pub run_mode: String, // "manual" | "unattended"
    pub host_preset: String,
    pub host_roles: BTreeMap<String, HostRoleConfig>,
    pub cloud_scope_mode: String, // "inherit" | "explicit"
    pub guardrails: Guardrails,
}

impl Default for KeyProfile {
    fn default() -> Self {
        Self {
            has_profile: false,
            workspace_id: "personal".into(),
            note: String::new(),
            run_mode: "manual".into(),
            host_preset: "custom".into(),
            host_roles: BTreeMap::new(),
            cloud_scope_mode: "inherit".into(),
            guardrails: Guardrails::default(),
        }
    }
}

pub(super) const PRESET_READONLY_TOOLS: &[&str] = &[
    "hosts_list",
    "fleet_status",
    "host_metrics",
    "metrics_history",
    "incidents_list",
    "containers_list",
    "jobs_list",
    "projects_list",
    "releases_list",
    "server_diagnose",
    "compose_list",
    "container_logs",
    "service_logs",
    "job_logs",
];

pub(super) const PRESET_STANDARD_TOOLS: &[&str] = &[
    "hosts_list",
    "fleet_status",
    "host_metrics",
    "metrics_history",
    "incidents_list",
    "containers_list",
    "jobs_list",
    "projects_list",
    "releases_list",
    "server_diagnose",
    "compose_list",
    "container_logs",
    "service_logs",
    "task_logs",
    "job_logs",
    "file_read",
    "file_list",
    "container_action",
    "compose_action",
    "network_probe",
    "service_preview",
    "service_deploy",
    "postgres_action",
];

pub(super) const PRESET_FULL_TOOLS: &[&str] = &[
    "hosts_list",
    "fleet_status",
    "host_metrics",
    "metrics_history",
    "incidents_list",
    "containers_list",
    "jobs_list",
    "projects_list",
    "releases_list",
    "server_diagnose",
    "compose_list",
    "container_logs",
    "service_logs",
    "task_logs",
    "job_logs",
    "file_read",
    "file_list",
    "container_action",
    "compose_action",
    "network_probe",
    "service_preview",
    "service_deploy",
    "postgres_action",
    "server_exec",
    "terminal_list",
    "terminal_tail",
    "terminal_send",
];

pub(super) fn host_role_tools(role: &HostRoleConfig) -> Vec<String> {
    match role.preset.as_str() {
        "readonly" => PRESET_READONLY_TOOLS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        "standard" => PRESET_STANDARD_TOOLS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        "full" => PRESET_FULL_TOOLS.iter().map(|s| (*s).to_owned()).collect(),
        _ => {
            let mut list: Vec<String> = role
                .tools
                .iter()
                .filter(|t| PRESET_FULL_TOOLS.contains(&t.as_str()))
                .cloned()
                .collect();
            if !list.is_empty() && !list.iter().any(|t| t == "hosts_list") {
                list.push("hosts_list".into());
            }
            list.sort();
            list.dedup();
            list
        }
    }
}

pub(super) fn load_profile(c: &Connection, key_kind: &str, key_id: &str) -> AppResult<KeyProfile> {
    let row = c
        .query_row(
            "SELECT workspace_id, note, run_mode, host_preset, host_roles_json, cloud_scope_mode, guardrails_json \
             FROM access_key_profiles WHERE key_kind=? AND key_id=?",
            params![key_kind, key_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            },
        )
        .optional()?;
    let Some((workspace_id, note, run_mode, host_preset, host_roles_raw, cloud_scope_mode, guardrails_raw)) = row else {
        return Ok(KeyProfile::default());
    };
    let host_roles: BTreeMap<String, HostRoleConfig> =
        serde_json::from_str(&host_roles_raw).map_err(|_| denied())?;
    let guardrails: Guardrails = serde_json::from_str(&guardrails_raw).map_err(|_| denied())?;
    Ok(KeyProfile {
        has_profile: true,
        workspace_id,
        note,
        run_mode,
        host_preset,
        host_roles,
        cloud_scope_mode,
        guardrails,
    })
}

impl KeyProfile {
    pub(super) fn permits_tool_on_host(&self, tool: &str, host_id: &str) -> bool {
        if matches!(tool, "request_wait" | "request_status" | "hosts_list") {
            return true;
        }
        let Some(role) = self.host_roles.get(host_id) else {
            return true;
        };
        let allowed_tools = host_role_tools(role);
        allowed_tools.iter().any(|t| t == tool)
    }

    pub(super) fn host_role_label(&self, host_id: &str) -> Option<&str> {
        self.host_roles.get(host_id).map(|r| r.preset.as_str())
    }
}

/// Detect dangerous shell commands (rm -rf, mkfs, dd to /dev, reboot/shutdown, firewall flush, pipe-to-shell, etc.).
pub(super) fn is_dangerous_shell_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    let normalized: String = lower
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let patterns = [
        "rm -rf",
        "rm -fr",
        "rm -r /",
        "rm --no-preserve-root",
        "mkfs",
        "wipefs",
        "fdisk ",
        "parted ",
        "dd if=",
        "shutdown",
        "poweroff",
        "reboot",
        "halt",
        "init 0",
        "init 6",
        "systemctl poweroff",
        "systemctl reboot",
        "systemctl halt",
        "chmod -r 777 /",
        "chown -r ",
        "iptables -f",
        "iptables --flush",
        "ufw disable",
        "nft flush ruleset",
        "kill -9 -1",
        "kill -9 1",
        ":(){ :|:& };:",
        "> /dev/sd",
        "> /dev/nvme",
        "truncate -s 0 /etc",
    ];
    if patterns.iter().any(|p| normalized.contains(p)) {
        return true;
    }
    // Pipe remote script directly into sh/bash
    if (normalized.contains("curl ") || normalized.contains("wget "))
        && (normalized.contains("| sh")
            || normalized.contains("| bash")
            || normalized.contains("|sh")
            || normalized.contains("|bash"))
    {
        return true;
    }
    false
}

/// Detect destructive container/stack actions.
pub(super) fn is_force_container_op(tool: &str, args: &Value) -> bool {
    match tool {
        "container_action" => {
            matches!(catalog::arg(args, "action"), "stop" | "rm" | "kill")
        }
        "compose_action" => {
            matches!(
                catalog::arg(args, "compose_action"),
                "stop" | "down" | "restore-images"
            )
        }
        "server_exec" | "terminal_send" => {
            let cmd = catalog::arg(args, "command").to_ascii_lowercase();
            let normalized: String = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
            [
                "docker rm -f",
                "docker rm --force",
                "docker rmi -f",
                "docker system prune",
                "docker volume rm",
                "docker volume prune",
                "docker compose down -v",
                "docker-compose down -v",
                "podman rm -f",
                "docker kill",
            ]
            .iter()
            .any(|p| normalized.contains(p))
        }
        _ => false,
    }
}

/// Evaluate high-risk host guardrails for a tool invocation.
/// Returns `Some((guardrail_name, policy))` if a guardrail matched.
pub(super) fn match_host_guardrail(
    guardrails: &Guardrails,
    tool: &str,
    args: &Value,
) -> Option<(&'static str, GuardrailPolicy)> {
    let mut matched: Option<(&'static str, GuardrailPolicy)> = None;
    let rank = |p: &GuardrailPolicy| match p {
        GuardrailPolicy::Allow => 0,
        GuardrailPolicy::Approval => 1,
        GuardrailPolicy::Deny => 2,
    };
    if is_force_container_op(tool, args) {
        matched = Some(("force_container", guardrails.force_container.clone()));
    }
    if matches!(tool, "server_exec" | "terminal_send")
        && is_dangerous_shell_command(catalog::arg(args, "command"))
    {
        let cand = ("dangerous_shell", guardrails.dangerous_shell.clone());
        if matched
            .as_ref()
            .is_none_or(|(_, cur)| rank(&cand.1) > rank(cur))
        {
            matched = Some(cand);
        }
    }
    matched
}

pub(super) fn guardrail_denied_error(guardrail: &str, tool: &str) -> AppError {
    AppError::Structured {
        status: StatusCode::FORBIDDEN,
        code: "GUARDRAIL_DENIED".into(),
        message: format!(
            "Operation '{tool}' is blocked by security guardrail '{guardrail}' (policy: deny)"
        ),
        details: json!({
            "guardrail": guardrail,
            "policy": "deny",
            "tool": tool,
        }),
    }
}

pub(super) fn verify_admin_workspace_manage(c: &Connection, username: &str, workspace_id: &str) -> AppResult<()> {
    let ok: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM ws_members m JOIN ws_spaces s ON s.id=m.ws \
         WHERE m.ws=? AND m.username=? AND m.disabled=0 AND m.role IN ('owner','admin') AND m.group_ids='[]')",
        params![workspace_id, username],
        |r| r.get(0),
    )?;
    if !ok {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "WORKSPACE_SCOPE".into(),
            message: format!("Workspace '{workspace_id}' does not exist or you lack admin access"),
            details: json!({"workspace_id": workspace_id}),
        });
    }
    iam_check(c, workspace_id, username, "keys.manage", None)
}

fn verify_host_in_workspace(c: &Connection, workspace_id: &str, host_id: &str) -> AppResult<()> {
    let exists_host: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM hosts WHERE id=?)",
        [host_id],
        |r| r.get(0),
    )?;
    if !exists_host {
        return Err(AppError::NotFound(format!("Unknown host: {host_id}")));
    }
    if workspace_id == "personal" {
        return Ok(());
    }
    let linked: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM ws_resources WHERE ws=? AND kind='host' AND external_id=?)",
        params![workspace_id, host_id],
        |r| r.get(0),
    )?;
    if !linked {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "WORKSPACE_SCOPE".into(),
            message: format!("Host '{host_id}' is not part of workspace '{workspace_id}'"),
            details: json!({"workspace_id": workspace_id, "host_id": host_id}),
        });
    }
    Ok(())
}

pub(super) fn verify_runtime_host_workspace(
    c: &Connection,
    workspace_id: &str,
    host_id: &str,
) -> AppResult<()> {
    if workspace_id.is_empty() || workspace_id == "personal" {
        return Ok(());
    }
    let linked: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM ws_resources WHERE ws=? AND kind='host' AND external_id=?)",
        params![workspace_id, host_id],
        |r| r.get(0),
    )?;
    if !linked {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "WORKSPACE_SCOPE".into(),
            message: format!("Host '{host_id}' is outside workspace '{workspace_id}'"),
            details: json!({"workspace_id": workspace_id, "host_id": host_id}),
        });
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct CloudGrantInput {
    account_id: String,
    #[serde(default = "default_cloud_preset")]
    permission_preset: String, // "read" | "read_write" | "delete_approval" | "custom"
    #[serde(default = "default_true")]
    allow_read: bool,
    #[serde(default)]
    allow_write: bool,
    #[serde(default = "default_deny_str")]
    allow_delete: String, // "allow" | "approval" | "deny"
}

fn default_cloud_preset() -> String {
    "read".into()
}
fn default_true() -> bool {
    true
}
fn default_deny_str() -> String {
    "deny".into()
}

impl CloudGrantInput {
    fn normalized(&self) -> AppResult<(String, bool, bool, String)> {
        match self.permission_preset.as_str() {
            "read" => Ok(("read".into(), true, false, "deny".into())),
            "read_write" => Ok(("read_write".into(), true, true, "allow".into())),
            "delete_approval" => Ok(("delete_approval".into(), true, true, "approval".into())),
            "custom" => {
                if !matches!(self.allow_delete.as_str(), "allow" | "approval" | "deny") {
                    return Err(bad("Invalid allow_delete policy"));
                }
                let allow_write = self.allow_write || self.allow_delete != "deny";
                let allow_read = self.allow_read || allow_write;
                Ok((
                    "custom".into(),
                    allow_read,
                    allow_write,
                    if allow_write {
                        self.allow_delete.clone()
                    } else {
                        "deny".into()
                    },
                ))
            }
            _ => Err(bad("Invalid cloud permission preset")),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct GithubGrantInput {
    account_id: String,
    #[serde(default = "default_cloud_preset")]
    permission_preset: String, // "read" | "read_write" | "delete_approval" | "custom"
    #[serde(default = "default_true")]
    allow_read: bool,
    #[serde(default)]
    allow_write: bool,
    #[serde(default = "default_deny_str")]
    allow_delete: String, // "allow" | "approval" | "deny"
    #[serde(default)]
    repo_allowlist: Vec<String>,
}

impl GithubGrantInput {
    fn normalized(&self) -> AppResult<(String, bool, bool, String, Vec<String>)> {
        let mut repos: Vec<String> = Vec::new();
        for raw in &self.repo_allowlist {
            let item = raw.trim();
            if item.is_empty() {
                continue;
            }
            let Some((owner, repo)) = item.split_once('/') else {
                return Err(bad("repo_allowlist entries must be 'owner/repo' or 'owner/*'"));
            };
            let owner_ok = !owner.is_empty()
                && owner.len() <= 100
                && !owner.contains("..")
                && owner
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
            let repo_ok = repo == "*"
                || (!repo.is_empty()
                    && repo.len() <= 100
                    && !repo.contains("..")
                    && repo
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')));
            if !owner_ok || !repo_ok {
                return Err(bad("Invalid GitHub repo_allowlist pattern"));
            }
            repos.push(format!("{owner}/{repo}"));
        }
        repos.sort();
        repos.dedup();
        if repos.len() > 50 {
            return Err(bad("repo_allowlist supports at most 50 patterns per account"));
        }
        let (preset, r, w, del) = match self.permission_preset.as_str() {
            "read" => ("read".into(), true, false, "deny".into()),
            "read_write" => ("read_write".into(), true, true, "allow".into()),
            "delete_approval" => ("delete_approval".into(), true, true, "approval".into()),
            "custom" => {
                if !matches!(self.allow_delete.as_str(), "allow" | "approval" | "deny") {
                    return Err(bad("Invalid allow_delete policy"));
                }
                let allow_write = self.allow_write || self.allow_delete != "deny";
                let allow_read = self.allow_read || allow_write;
                (
                    "custom".into(),
                    allow_read,
                    allow_write,
                    if allow_write {
                        self.allow_delete.clone()
                    } else {
                        "deny".into()
                    },
                )
            }
            _ => return Err(bad("Invalid GitHub permission preset")),
        };
        Ok((preset, r, w, del, repos))
    }
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct ConfirmFingerprintItem {
    pub(super) host_id: String,
    pub(super) algorithm: String,
    pub(super) fingerprint: String,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct SaveAccessKeyRequest {
    pub(super) version: Option<i64>,
    pub(super) name: String,
    #[serde(default)]
    pub(super) note: String,
    #[serde(default = "default_personal")]
    pub(super) workspace_id: String,
    pub(super) days: Option<u32>,
    #[serde(default = "default_manual")]
    pub(super) run_mode: String, // "unattended" | "manual"
    #[serde(default = "default_true")]
    pub(super) direct: bool,
    #[serde(default = "access::normal")]
    pub(super) priority: u8,
    #[serde(default)]
    pub(super) host_ids: Vec<String>,
    #[serde(default)]
    pub(super) host_tags: Vec<String>,
    #[serde(default = "default_custom")]
    pub(super) host_preset: String,
    #[serde(default)]
    pub(super) host_roles: BTreeMap<String, HostRoleConfig>,
    #[serde(default)]
    pub(super) actions: access::Actions,
    #[serde(default)]
    pub(super) cloud_grants: Vec<CloudGrantInput>,
    #[serde(default)]
    pub(super) github_grants: Vec<GithubGrantInput>,
    #[serde(default)]
    pub(super) guardrails: Guardrails,
    #[serde(default)]
    pub(super) workspace_permissions: Vec<String>,
    #[serde(default)]
    pub(super) workspace_group_ids: Vec<String>,
    #[serde(default)]
    pub(super) confirm_fingerprints: Vec<ConfirmFingerprintItem>,
}

impl SaveAccessKeyRequest {
    /// OAuth "read/write" must not inherit the legacy preset's implicit
    /// deletion permission. Reject contradictory flags instead of inferring
    /// additional capabilities from one of them.
    pub(super) fn validate_oauth_grants(&mut self) -> AppResult<()> {
        let check = |preset: &mut String, read: bool, write: bool, delete: &str| {
            if !read || (!write && delete != "deny") {
                return Err(bad("Inconsistent OAuth account permissions"));
            }
            match preset.as_str() {
                "read" if !write => Ok(()),
                "read_write" if write && delete == "deny" => {
                    *preset = "custom".into();
                    Ok(())
                }
                "delete_approval" if write && delete == "approval" => Ok(()),
                "custom" if matches!(delete, "deny" | "approval") => Ok(()),
                _ => Err(bad("OAuth account preset conflicts with granted permissions")),
            }
        };
        for grant in &mut self.cloud_grants {
            check(&mut grant.permission_preset, grant.allow_read, grant.allow_write, &grant.allow_delete)?;
        }
        for grant in &mut self.github_grants {
            check(&mut grant.permission_preset, grant.allow_read, grant.allow_write, &grant.allow_delete)?;
        }
        Ok(())
    }
}

fn default_personal() -> String {
    "personal".into()
}
fn default_manual() -> String {
    "manual".into()
}
fn default_custom() -> String {
    "custom".into()
}

fn derive_scopes_and_tools(
    host_ids: &[String],
    host_tags: &[String],
    host_preset: &str,
    host_roles: &BTreeMap<String, HostRoleConfig>,
    cloud_grants: &[(String, bool, bool, String)],
    github_grants: &[(String, bool, bool, String)],
) -> AppResult<(Vec<String>, Vec<String>, BTreeMap<String, HostRoleConfig>)> {
    let mut scope_set: BTreeSet<String> = BTreeSet::new();
    let mut tool_set: BTreeSet<String> = BTreeSet::new();
    let mut normalized_roles: BTreeMap<String, HostRoleConfig> = BTreeMap::new();
    let mut all_hosts_full_scope = true;

    for hid in host_ids {
        let role = host_roles
            .get(hid)
            .cloned()
            .unwrap_or_else(|| HostRoleConfig {
                preset: if matches!(host_preset, "readonly" | "standard" | "full") {
                    host_preset.to_owned()
                } else {
                    "readonly".to_owned()
                },
                tools: vec![],
            });
        if !matches!(
            role.preset.as_str(),
            "readonly" | "standard" | "full" | "custom"
        ) {
            return Err(bad("Invalid host role preset"));
        }
        let tools = host_role_tools(&role);
        if tools.is_empty() {
            return Err(bad("Each selected host must allow at least one tool"));
        }
        if role.preset != "full" {
            all_hosts_full_scope = false;
        }
        for t in &tools {
            tool_set.insert(t.clone());
            let req = catalog::required_scope_for_tool(t);
            if !req.is_empty() {
                scope_set.insert(req.to_owned());
            } else if t == "hosts_list" {
                scope_set.insert("monitor".into());
            }
        }
        normalized_roles.insert(
            hid.clone(),
            HostRoleConfig {
                preset: role.preset,
                tools: if role.tools.is_empty() {
                    vec![]
                } else {
                    tools
                },
            },
        );
    }

    if !host_tags.is_empty() {
        scope_set.insert("monitor".into());
        for t in catalog::tools_for_scope("monitor") {
            tool_set.insert(t.to_owned());
        }
        tool_set.insert("hosts_list".into());
    }

    let mut any_cloud_read = false;
    let mut any_cloud_write = false;
    for (_, allow_read, allow_write, _) in cloud_grants {
        if *allow_read {
            any_cloud_read = true;
        }
        if *allow_write {
            any_cloud_write = true;
        }
    }
    if any_cloud_read {
        scope_set.insert("cloud.read".into());
        tool_set.insert("cloud_accounts_list".into());
        tool_set.insert("cloud_api_call".into());
    }
    if any_cloud_write {
        scope_set.insert("cloud.read".into());
        scope_set.insert("cloud.write".into());
        tool_set.insert("cloud_accounts_list".into());
        tool_set.insert("cloud_api_call".into());
    }

    let mut any_github_read = false;
    let mut any_github_write = false;
    for (_, allow_read, allow_write, _) in github_grants {
        if *allow_read {
            any_github_read = true;
        }
        if *allow_write {
            any_github_write = true;
        }
    }
    if any_github_read || any_github_write {
        scope_set.insert("github.read".into());
        tool_set.insert("github_accounts_list".into());
        tool_set.insert("github_repos_list".into());
        tool_set.insert("github_repo_get".into());
        tool_set.insert("github_api_call".into());
        tool_set.insert("github_operation".into());
        tool_set.insert("github_capabilities".into());
    }
    if any_github_write {
        scope_set.insert("github.write".into());
    }

    if scope_set.is_empty() {
        return Err(bad(
            "Select at least one host, dynamic tag, cloud account, or GitHub account to authorize",
        ));
    }

    let mut scopes: Vec<String> = scope_set.into_iter().collect();
    access::normalize_scopes(&mut scopes);

    // If tool_set equals all tools permitted by scopes, keep access.tools empty (cleaner & idiomatic).
    let probe = Key {
        scopes: scopes.clone(),
        ..Key::default()
    };
    let scope_tools: BTreeSet<String> = catalog::effective_tools(&probe)
        .into_iter()
        .filter(|t| !matches!(*t, "request_wait" | "request_status"))
        .map(str::to_owned)
        .collect();
    let tools = if all_hosts_full_scope || tool_set == scope_tools {
        vec![]
    } else {
        let mut t: Vec<String> = tool_set.into_iter().collect();
        access::normalize_tools(&mut t);
        t
    };

    Ok((scopes, tools, normalized_roles))
}

fn validate_basic_save_input(req: &mut SaveAccessKeyRequest, is_create: bool) -> AppResult<()> {
    req.name = req.name.trim().to_owned();
    req.note = req.note.trim().to_owned();
    req.host_ids.sort();
    req.host_ids.dedup();
    req.host_tags.sort();
    req.host_tags.dedup();
    if req.name.is_empty()
        || req.name.len() > 100
        || req.name.chars().any(char::is_control)
        || crate::ai::redactor::redact_sensitive(&req.name) != req.name
    {
        return Err(bad("Invalid key name"));
    }
    if req.note.len() > 240
        || req.note.chars().any(char::is_control)
        || crate::ai::redactor::redact_sensitive(&req.note) != req.note
    {
        return Err(bad("Invalid key note (max 240 chars, no secrets)"));
    }
    if !matches!(req.run_mode.as_str(), "manual" | "unattended") {
        return Err(bad("run_mode must be 'manual' or 'unattended'"));
    }
    if req.priority > 2 {
        return Err(bad("Invalid queue priority"));
    }
    if is_create {
        let days = req.days.unwrap_or(30);
        if !(1..=365).contains(&days) {
            return Err(bad("Validity days must be between 1 and 365"));
        }
        req.days = Some(days);
    } else if req.days.is_some_and(|d| !(1..=365).contains(&d)) {
        return Err(bad("Validity days must be between 1 and 365"));
    }
    for item in &req.confirm_fingerprints {
        if item.host_id.is_empty()
            || item.algorithm.trim().is_empty()
            || !item.fingerprint.starts_with("SHA256:")
            || item.fingerprint.len() < 16
        {
            return Err(bad("Invalid SSH fingerprint confirmation entry"));
        }
    }
    Ok(())
}

async fn overview(State(st): State<AppState>, auth: UnlockedAuth) -> AppResult<Json<Value>> {
    Ok(Json(overview_value(&st, auth).await?))
}

pub(super) async fn overview_value(st: &AppState, auth: UnlockedAuth) -> AppResult<Value> {
    let owner = auth.session.identity.username.clone();
    let grant_epoch = auth.session.identity.grant.clone();
    let _ = crate::api::workspaces::migrate_legacy_cloudflare_keys(st, &owner).await;
    let (unattended_configured, unattended_ready, unattended_reason) =
        unattended::check_readiness(st).await;

    let (workspaces, hosts, cloud_accounts, github_accounts, github_sso, oauth_summary, keys, mut requests) = st
        .db
        .with_conn(move |c| {
            cleanup(c)?;
            // 1. Workspaces where admin has owner/admin role
            let mut ws_stmt = c.prepare(
                "SELECT s.id, s.name, s.kind, s.organization \
                 FROM ws_spaces s JOIN ws_members m ON m.ws=s.id \
                 WHERE m.username=? AND m.disabled=0 AND m.role IN ('owner','admin') \
                 ORDER BY s.id!='personal', s.name",
            )?;
            let ws_rows: Vec<(String, String, String, String)> = ws_stmt
                .query_map([&owner], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut ws_name_map: HashMap<String, String> = HashMap::new();
            let mut workspaces = Vec::new();
            for (wid, wname, wkind, worg) in &ws_rows {
                if verify_admin_workspace_manage(c,&owner,wid).is_err() { continue; }
                ws_name_map.insert(wid.clone(), wname.clone());
                let mut g_stmt = c.prepare(
                    "SELECT id, name, project, environment FROM ws_groups WHERE ws=? ORDER BY id!='default', name",
                )?;
                let groups: Vec<Value> = g_stmt
                    .query_map([wid], |r| {
                        Ok(json!({
                            "id": r.get::<_, String>(0)?,
                            "name": r.get::<_, String>(1)?,
                            "project": r.get::<_, String>(2)?,
                            "environment": r.get::<_, String>(3)?,
                        }))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                workspaces.push(json!({
                    "id": wid,
                    "name": wname,
                    "kind": wkind,
                    "organization": worg,
                    "groups": groups,
                }));
            }

            // 2. Hosts + workspace membership + known_hosts fingerprint
            let mut host_ws_map: HashMap<String, BTreeMap<String, String>> = HashMap::new();
            let mut r_stmt = c.prepare(
                "SELECT external_id, ws, group_id FROM ws_resources WHERE kind='host'",
            )?;
            for row in r_stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })? {
                let (hid, ws, gid) = row?;
                host_ws_map.entry(hid).or_default().insert(ws, gid);
            }
            let mut host_records: HashMap<String, HostRecord> = HashMap::new();
            let mut known_fp_map: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
            let mut h_stmt = c.prepare(
                "SELECT h.id, h.name, h.hostname, h.port, h.username, h.auth_type, \
                        h.encrypted_password, h.encrypted_private_key, h.encrypted_passphrase, \
                        h.jump_host_id, h.tags, h.notes, h.created_at, h.updated_at, \
                        k.algorithm, k.fingerprint \
                 FROM hosts h \
                 LEFT JOIN known_hosts k ON k.hostname=h.hostname AND k.port=h.port \
                 ORDER BY h.name",
            )?;
            let mut hosts_out = Vec::new();
            for row in h_stmt.query_map([], |r| {
                let tags_raw: String = r.get(10)?;
                let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
                let auth_type_str: String = r.get(5)?;
                let auth_type = if auth_type_str == "private_key" {
                    crate::db::models::AuthType::PrivateKey
                } else {
                    crate::db::models::AuthType::Password
                };
                let rec = HostRecord {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    hostname: r.get(2)?,
                    port: r.get(3)?,
                    username: r.get(4)?,
                    auth_type,
                    encrypted_password: r.get(6)?,
                    encrypted_private_key: r.get(7)?,
                    encrypted_passphrase: r.get(8)?,
                    jump_host_id: r.get(9)?,
                    tags,
                    notes: r.get(11)?,
                    created_at: r.get(12)?,
                    updated_at: r.get(13)?,
                };
                let algo: Option<String> = r.get(14)?;
                let fp: Option<String> = r.get(15)?;
                Ok((rec, algo, fp))
            })? {
                let (rec, algo, fp) = row?;
                let mut ws_groups = host_ws_map.remove(&rec.id).unwrap_or_default();
                ws_groups
                    .entry("personal".into())
                    .or_insert_with(|| "default".into());
                ws_groups.retain(|ws,_| ws_name_map.contains_key(ws)
                    && iam_check(c,ws,&owner,"inventory.read",Some(&rec.id)).is_ok());
                if ws_groups.is_empty() { continue; }
                let ws_ids: Vec<String> = ws_groups.keys().cloned().collect();
                let fp_status = if fp.is_some() {
                    "verified"
                } else {
                    "unverified"
                };
                known_fp_map.insert(rec.id.clone(), (algo.clone(), fp.clone()));
                hosts_out.push(json!({
                    "id": rec.id,
                    "name": rec.name,
                    "hostname": rec.hostname,
                    "port": rec.port,
                    "username": rec.username,
                    "tags": rec.tags,
                    "jump_host_id": rec.jump_host_id,
                    "workspace_ids": ws_ids,
                    "workspace_groups": ws_groups,
                    "known_host_algorithm": algo,
                    "known_host_fingerprint": fp,
                    "fingerprint_status": fp_status,
                }));
                host_records.insert(rec.id.clone(), rec);
            }

            // 3. Cloud accounts visible in admin's workspaces (owned + cross-workspace shares)
            let mut shares_by_acct: HashMap<(String, String), Vec<Value>> = HashMap::new();
            let mut sh_stmt = c.prepare(
                "SELECT owner_ws, account_id, target_ws, target_group_id, allow_write FROM ws_cloud_shares",
            )?;
            for row in sh_stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, bool>(4)?,
                ))
            })? {
                let (ows, aid, tws, tgid, aw) = row?;
                if ws_name_map.contains_key(&tws) && iam_check(c,&tws,&owner,"cloud.read",None).is_ok() {
                    let aw = aw && iam_check(c,&tws,&owner,"cloud.write",None).is_ok();
                    shares_by_acct.entry((ows, aid)).or_default().push(json!({
                        "workspace_id": tws,
                        "shared": true,
                        "allow_write": aw,
                        "group_id": tgid,
                    }));
                }
            }
            let mut ca_stmt = c.prepare(
                "SELECT a.ws, a.id, a.group_id, a.name, a.provider, a.region, a.account_id, a.enabled, \
                        CASE WHEN NOT a.enabled THEN 'disabled' WHEN a.expires<=unixepoch() THEN 'expired' \
                             WHEN a.lease_until>unixepoch() THEN 'syncing' ELSE a.status END, \
                        a.last_sync, \
                        (SELECT count(*) FROM ws_cloud_items i JOIN ws_resources r ON i.ws=r.ws AND i.resource=r.id WHERE i.ws=a.ws AND i.account=a.id AND r.state!='missing'), \
                        a.delegated IS NOT NULL \
                 FROM ws_cloud_accounts a ORDER BY a.name, a.id",
            )?;
            let mut cloud_accounts = Vec::new();
            let mut cloud_ws_count: HashMap<String, usize> = HashMap::new();
            for row in ca_stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, bool>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, bool>(11)?,
                ))
            })? {
                let (ows, aid, gid, name, provider, region, paid, enabled, status, last_sync, count, legacy_del) = row?;
                let mut visible = Vec::new();
                if ws_name_map.contains_key(&ows) && (ows!="personal" || cloud_owner(c,&aid,&owner)?)
                    && iam_check(c,&ows,&owner,"cloud.read",None).is_ok() {
                    visible.push(json!({
                        "workspace_id": ows,
                        "shared": false,
                        "allow_write": iam_check(c,&ows,&owner,"cloud.write",None).is_ok(),
                        "group_id": gid,
                    }));
                    *cloud_ws_count.entry(ows.clone()).or_default() += 1;
                }
                if let Some(shared_list) = shares_by_acct.remove(&(ows.clone(), aid.clone())) {
                    for s in shared_list {
                        if let Some(tws) = s["workspace_id"].as_str() {
                            *cloud_ws_count.entry(tws.to_owned()).or_default() += 1;
                        }
                        visible.push(s);
                    }
                }
                if visible.is_empty() {
                    continue;
                }
                cloud_accounts.push(json!({
                    "account_id": aid,
                    "name": name,
                    "provider": provider,
                    "region": region,
                    "provider_account_id": paid,
                    "owner_ws": ows,
                    "owner_ws_name": ws_name_map.get(&ows).cloned().unwrap_or_else(|| ows.clone()),
                    "visible_in_workspaces": visible,
                    "enabled": enabled,
                    "status": status,
                    "last_sync": last_sync,
                    "resource_count": count,
                    "legacy_delegated": legacy_del,
                }));
            }

            let mut github_accounts = github::list_bound_accounts_conn(c)?;
            for account in &mut github_accounts {
                let id = account["account_id"].as_str().ok_or_else(denied)?;
                let mut visible = Vec::new();
                for ws in ws_name_map.keys() {
                    if (ws=="personal" && require_github_owner(c,id,&owner).is_err())
                        || iam_check(c,ws,&owner,"github.read",None).is_err()
                        || require_github_binding(c,ws,id,false,false).is_err() {continue;}
                    let write = iam_check(c,ws,&owner,"github.write",None).is_ok()
                        && require_github_binding(c,ws,id,true,false).is_ok();
                    visible.push(json!({"workspace_id":ws,"allow_write":write,
                        "allow_delete":write && require_github_binding(c,ws,id,true,true).is_ok()}));
                }
                account["visible_in_workspaces"]=json!(visible);
            }
            github_accounts.retain(|a|a["visible_in_workspaces"].as_array().is_some_and(|v|!v.is_empty()));
            let github_sso = github::sso_separation_summary(c)?;
            let (oauth_summary, oauth_key_map) = super::oauth::load_oauth_summary_conn(c, &owner)?;

            // 4. Unified Keys: olk_ (`client_keys`) + ows_ (`ws_keys`)
            let now_ts = chrono::Utc::now().timestamp();
            let mut keys_out = Vec::new();

            // 4a. client_keys (`olk_`)
            let mut ck_stmt = c.prepare(
                "SELECT k.id, k.name, k.hint, json(k.scopes), k.direct, k.created, k.expires, k.last_used, k.revoked, \
                        (SELECT json_group_array(host_id) FROM client_targets WHERE key_id=k.id), \
                        CASE WHEN k.turbo_until>unixepoch() AND k.revoked IS NULL AND k.turbo_epoch=?2 THEN k.turbo_until END, \
                        coalesce(a.host_tags,'[]'), coalesce(a.tools,'[]'), coalesce(a.actions,'{}'), \
                        coalesce(a.priority,1), coalesce(a.disabled,0), coalesce(a.version,0), p.valid_until, p.hint \
                 FROM client_keys k \
                 LEFT JOIN client_access a ON a.key_id=k.id \
                 LEFT JOIN client_previous p ON p.key_id=k.id AND p.valid_until>unixepoch() \
                 WHERE k.owner=?1 AND k.digest<>'deleted:'||k.id \
                 ORDER BY k.revoked IS NULL AND k.expires>unixepoch() DESC, k.created DESC LIMIT 100",
            )?;
            let ck_rows: Vec<_> = ck_stmt
                .query_map(params![owner, grant_epoch], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, bool>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, Option<i64>>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, Option<i64>>(10)?,
                        r.get::<_, String>(11)?,
                        r.get::<_, String>(12)?,
                        r.get::<_, String>(13)?,
                        r.get::<_, u8>(14)?,
                        r.get::<_, bool>(15)?,
                        r.get::<_, i64>(16)?,
                        r.get::<_, Option<i64>>(17)?,
                        r.get::<_, Option<String>>(18)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            for (
                id, name, hint, scopes_raw, direct, created, expires, last_used, revoked,
                hosts_raw, turbo_until, tags_raw, tools_raw, actions_raw, priority, disabled,
                version, prev_until, prev_hint,
            ) in ck_rows
            {
                let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();
                let host_ids: Vec<String> = serde_json::from_str(&hosts_raw).unwrap_or_default();
                let host_tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
                let mut tools: Vec<String> = serde_json::from_str(&tools_raw).unwrap_or_default();
                access::normalize_tools(&mut tools);
                let actions: Value = serde_json::from_str(&actions_raw).unwrap_or_else(|_| json!({}));
                let profile = load_profile(c, "client", &id)?;
                if !ws_name_map.contains_key(&profile.workspace_id) { continue; }

                // Load SSH grants + result grants for this key
                let mut ssh_map: HashMap<String, (String, bool)> = HashMap::new();
                let mut sg_stmt = c.prepare(
                    "SELECT host_id, binding, locked FROM client_ssh_grants WHERE key_id=?",
                )?;
                for g in sg_stmt.query_map([&id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, bool>(2)?))
                })? {
                    let (hid, b, locked) = g?;
                    ssh_map.insert(hid, (b, locked));
                }
                let mut res_map: HashMap<String, bool> = HashMap::new();
                let mut rg_stmt =
                    c.prepare("SELECT host_id, locked FROM client_result_grants WHERE key_id=?")?;
                for g in rg_stmt.query_map([&id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)))? {
                    let (hid, locked) = g?;
                    res_map.insert(hid, locked);
                }

                let mut host_grants = serde_json::Map::new();
                for hid in &host_ids {
                    let fp_opt = known_fp_map.get(hid).and_then(|(_, fp)| fp.clone());
                    let ssh_entry = ssh_map.get(hid);
                    let mut fp_status = if fp_opt.is_some() {
                        "verified"
                    } else {
                        "unverified"
                    };
                    let ssh_status = if let Some(hrec) = host_records.get(hid) {
                        if hrec.jump_host_id.is_some() {
                            "unavailable"
                        } else if let Some((saved_b, locked)) = ssh_entry {
                            if *locked {
                                "locked"
                            } else if let Some(ref fp) = fp_opt {
                                if unattended::host_binding(&id, hrec, fp) == *saved_b {
                                    if unattended_ready {
                                        "enabled"
                                    } else {
                                        "unavailable"
                                    }
                                } else {
                                    fp_status = "changed";
                                    "changed"
                                }
                            } else {
                                fp_status = "unverified";
                                "unverified"
                            }
                        } else {
                            "manual"
                        }
                    } else {
                        "unavailable"
                    };
                    let result_status = match res_map.get(hid) {
                        Some(true) => "locked",
                        Some(false) => "enabled",
                        None => "manual",
                    };
                    host_grants.insert(
                        hid.clone(),
                        json!({
                            "ssh_status": ssh_status,
                            "result_status": result_status,
                            "fingerprint": fp_opt,
                            "fingerprint_status": fp_status,
                        }),
                    );
                }

                // Load per-key cloud grants
                let mut cg_stmt = c.prepare(
                    "SELECT owner_ws, account_id, permission_preset, allow_read, allow_write, allow_delete, sealed IS NOT NULL \
                     FROM access_key_cloud_grants WHERE key_kind='client' AND key_id=? ORDER BY account_id",
                )?;
                let cloud_grants: Vec<Value> = cg_stmt
                    .query_map([&id], |r| {
                        Ok(json!({
                            "owner_ws": r.get::<_, String>(0)?,
                            "account_id": r.get::<_, String>(1)?,
                            "permission_preset": r.get::<_, String>(2)?,
                            "allow_read": r.get::<_, bool>(3)?,
                            "allow_write": r.get::<_, bool>(4)?,
                            "allow_delete": r.get::<_, String>(5)?,
                            "unattended_ready": r.get::<_, bool>(6)? && unattended_ready,
                        }))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                let mut gg_stmt = c.prepare(
                    "SELECT account_id, permission_preset, allow_read, allow_write, allow_delete, repo_allowlist_json, sealed IS NOT NULL \
                     FROM access_key_github_grants WHERE key_kind='client' AND key_id=? ORDER BY account_id",
                )?;
                let github_grants: Vec<Value> = gg_stmt
                    .query_map([&id], |r| {
                        let repos_raw: String = r.get(5)?;
                        let repos: Value = serde_json::from_str(&repos_raw).unwrap_or_else(|_| json!([]));
                        Ok(json!({
                            "account_id": r.get::<_, String>(0)?,
                            "permission_preset": r.get::<_, String>(1)?,
                            "allow_read": r.get::<_, i64>(2)? != 0,
                            "allow_write": r.get::<_, i64>(3)? != 0,
                            "allow_delete": r.get::<_, String>(4)?,
                            "repo_allowlist": repos,
                            "unattended_ready": r.get::<_, bool>(6)? && unattended_ready,
                        }))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                let has_any_unattended = !ssh_map.is_empty()
                    || cloud_grants
                        .iter()
                        .any(|g| g["unattended_ready"].as_bool() == Some(true))
                    || github_grants
                        .iter()
                        .any(|g| g["unattended_ready"].as_bool() == Some(true));
                let run_mode = if profile.has_profile {
                    profile.run_mode.clone()
                } else if has_any_unattended {
                    "unattended".into()
                } else {
                    "manual".into()
                };

                let preview = Key {
                    tool_snapshot: Some(iam::snapshot(c,"client",&id)?),
                    scopes: scopes.clone(),
                    access: Access {
                        tools: tools.clone(),
                        ..Access::default()
                    },
                    ..Key::default()
                };
                let eff_tools = catalog::effective_tools(&preview);
                let status = if revoked.is_some() {
                    "revoked"
                } else if expires <= now_ts {
                    "expired"
                } else if disabled {
                    "disabled"
                } else {
                    "active"
                };
                let has_cloud_scope = scopes.iter().any(|s| is_cloud_scope(s));
                let auth_cloud_count = if profile.cloud_scope_mode == "explicit" {
                    cloud_grants.len()
                } else if has_cloud_scope {
                    *cloud_ws_count.get(&profile.workspace_id).unwrap_or(&0)
                } else {
                    0
                };

                let key_oauth = oauth_key_map.get(&id);
                let mut key_obj = json!({
                    "kind": "client",
                    "id": id,
                    "name": name,
                    "note": profile.note,
                    "hint": hint,
                    "workspace_id": profile.workspace_id,
                    "workspace_name": ws_name_map.get(&profile.workspace_id).cloned().unwrap_or_else(|| profile.workspace_id.clone()),
                    "service_id": null,
                    "service_name": null,
                    "run_mode": run_mode,
                    "has_profile": profile.has_profile,
                    "status": status,
                    "disabled": disabled,
                    "revoked": revoked,
                    "created": created,
                    "expires": expires,
                    "last_used": last_used,
                    "version": version,
                    "previous_until": prev_until,
                    "previous_hint": prev_hint,
                    "turbo_until": turbo_until,
                    "direct": direct,
                    "priority": priority,
                    "scopes": scopes,
                    "host_ids": host_ids,
                    "host_tags": host_tags,
                    "tools": tools,
                    "actions": actions,
                    "effective_tools": eff_tools,
                    "host_preset": profile.host_preset,
                    "host_roles": profile.host_roles,
                    "host_grants": host_grants,
                    "cloud_scope_mode": profile.cloud_scope_mode,
                    "cloud_grants": cloud_grants,
                    "github_grants": github_grants,
                    "guardrails": profile.guardrails,
                    "workspace_permissions": [],
                    "workspace_group_ids": [],
                    "authorized_host_count": host_ids.len(),
                    "authorized_cloud_count": auth_cloud_count,
                    "authorized_github_count": github_grants.len(),
                });
                key_obj["oauth"] = json!(key_oauth);
                keys_out.push(key_obj);
            }

            // 4b. Workspace keys (`ows_`) from all workspaces where admin has owner/admin role
            let mut wk_stmt = c.prepare(
                "SELECT k.id, k.ws, k.service_id, s.name, s.disabled, k.name, k.hint, k.disabled, k.revoked, \
                        k.expires, k.permissions, k.group_ids, k.host_ids, k.last_used, k.version, k.overlap_until \
                 FROM ws_keys k \
                 JOIN ws_services s ON s.ws=k.ws AND s.id=k.service_id \
                 JOIN ws_members m ON m.ws=k.ws AND m.username=?1 AND m.disabled=0 AND m.role IN ('owner','admin') \
                 ORDER BY k.revoked IS NULL AND k.expires>unixepoch() DESC, k.name",
            )?;
            let wk_rows: Vec<_> = wk_stmt
                .query_map([&owner], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, bool>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, bool>(7)?,
                        r.get::<_, Option<i64>>(8)?,
                        r.get::<_, i64>(9)?,
                        r.get::<_, String>(10)?,
                        r.get::<_, String>(11)?,
                        r.get::<_, String>(12)?,
                        r.get::<_, Option<i64>>(13)?,
                        r.get::<_, i64>(14)?,
                        r.get::<_, Option<i64>>(15)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            for (
                id, ws, service_id, service_name, svc_disabled, name, hint, disabled, revoked,
                expires, perms_raw, groups_raw, hosts_raw, last_used, version, overlap_until,
            ) in wk_rows
            {
                if !ws_name_map.contains_key(&ws) { continue; }
                let ws_perms: Vec<String> = serde_json::from_str(&perms_raw).unwrap_or_default();
                let ws_groups: Vec<String> = serde_json::from_str(&groups_raw).unwrap_or_default();
                let host_ids: Vec<String> = serde_json::from_str(&hosts_raw).unwrap_or_default();
                let profile = load_profile(c, "workspace", &id)?;

                let mut cg_stmt = c.prepare(
                    "SELECT owner_ws, account_id, permission_preset, allow_read, allow_write, allow_delete, sealed IS NOT NULL \
                     FROM access_key_cloud_grants WHERE key_kind='workspace' AND key_id=? ORDER BY account_id",
                )?;
                let cloud_grants: Vec<Value> = cg_stmt
                    .query_map([&id], |r| {
                        Ok(json!({
                            "owner_ws": r.get::<_, String>(0)?,
                            "account_id": r.get::<_, String>(1)?,
                            "permission_preset": r.get::<_, String>(2)?,
                            "allow_read": r.get::<_, bool>(3)?,
                            "allow_write": r.get::<_, bool>(4)?,
                            "allow_delete": r.get::<_, String>(5)?,
                            "unattended_ready": r.get::<_, bool>(6)? && unattended_ready,
                        }))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                let mut gg_stmt = c.prepare(
                    "SELECT account_id, permission_preset, allow_read, allow_write, allow_delete, repo_allowlist_json, sealed IS NOT NULL \
                     FROM access_key_github_grants WHERE key_kind='workspace' AND key_id=? ORDER BY account_id",
                )?;
                let github_grants: Vec<Value> = gg_stmt
                    .query_map([&id], |r| {
                        let repos_raw: String = r.get(5)?;
                        let repos: Value = serde_json::from_str(&repos_raw).unwrap_or_else(|_| json!([]));
                        Ok(json!({
                            "account_id": r.get::<_, String>(0)?,
                            "permission_preset": r.get::<_, String>(1)?,
                            "allow_read": r.get::<_, i64>(2)? != 0,
                            "allow_write": r.get::<_, i64>(3)? != 0,
                            "allow_delete": r.get::<_, String>(4)?,
                            "repo_allowlist": repos,
                            "unattended_ready": r.get::<_, bool>(6)? && unattended_ready,
                        }))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                let mut scopes = Vec::new();
                if ws_perms.iter().any(|p| p == "cloud.read") {
                    scopes.push("cloud.read".into());
                }
                if ws_perms.iter().any(|p| p == "cloud.write") {
                    scopes.push("cloud.write".into());
                }
                if ws_perms.iter().any(|p| p == "github.read") {
                    scopes.push("github.read".into());
                }
                if ws_perms.iter().any(|p| p == "github.write") {
                    scopes.push("github.write".into());
                }
                let preview = Key {
                    tool_snapshot: Some(iam::snapshot(c,"workspace",&id)?),
                    workspace_proof: Some("preview".into()),
                    scopes: scopes.clone(),
                    ..Key::default()
                };
                let eff_tools = catalog::effective_tools(&preview);
                let status = if revoked.is_some() {
                    "revoked"
                } else if expires <= now_ts {
                    "expired"
                } else if disabled || svc_disabled {
                    "disabled"
                } else {
                    "active"
                };
                let run_mode = if profile.has_profile {
                    profile.run_mode.clone()
                } else {
                    "manual".into()
                };
                let auth_cloud_count = if profile.cloud_scope_mode == "explicit" {
                    cloud_grants.len()
                } else if !scopes.is_empty() {
                    *cloud_ws_count.get(&ws).unwrap_or(&0)
                } else {
                    0
                };

                keys_out.push(json!({
                    "kind": "workspace",
                    "id": id,
                    "name": name,
                    "note": profile.note,
                    "hint": hint,
                    "workspace_id": ws,
                    "workspace_name": ws_name_map.get(&ws).cloned().unwrap_or_else(|| ws.clone()),
                    "service_id": service_id,
                    "service_name": service_name,
                    "run_mode": run_mode,
                    "has_profile": profile.has_profile,
                    "status": status,
                    "disabled": disabled || svc_disabled,
                    "revoked": revoked,
                    "created": null,
                    "expires": expires,
                    "last_used": last_used,
                    "version": version,
                    "previous_until": overlap_until,
                    "previous_hint": null,
                    "turbo_until": null,
                    "direct": true,
                    "priority": 1,
                    "scopes": scopes,
                    "host_ids": host_ids,
                    "host_tags": [],
                    "tools": [],
                    "actions": {},
                    "effective_tools": eff_tools,
                    "host_preset": "custom",
                    "host_roles": {},
                    "host_grants": {},
                    "cloud_scope_mode": profile.cloud_scope_mode,
                    "cloud_grants": cloud_grants,
                    "github_grants": github_grants,
                    "guardrails": profile.guardrails,
                    "workspace_permissions": ws_perms,
                    "workspace_group_ids": ws_groups,
                    "authorized_host_count": host_ids.len(),
                    "authorized_cloud_count": auth_cloud_count,
                    "authorized_github_count": github_grants.len(),
                }));
            }

            // 5. Pending/recent client approval requests
            let items = c
                .prepare(
                    "SELECT r.id, k.name, r.host_id, r.tool, r.status, r.created, r.request_id, r.payload, \
                            r.key_id, r.mode, r.phase, r.svc, r.wait_ms, coalesce(a.priority,1) \
                     FROM client_requests r JOIN client_keys k ON k.id=r.key_id \
                     LEFT JOIN client_admissions a ON a.task_id=r.id \
                     WHERE k.owner=? ORDER BY r.status='pending' DESC, r.created DESC LIMIT 60",
                )?
                .query_map([&owner], |r| {
                    Ok(json!({
                        "id": r.get::<_, String>(0)?,
                        "key_name": r.get::<_, String>(1)?,
                        "host_id": r.get::<_, String>(2)?,
                        "tool": r.get::<_, String>(3)?,
                        "status": r.get::<_, String>(4)?,
                        "created": r.get::<_, i64>(5)?,
                        "request_id": r.get::<_, String>(6)?,
                        "payload": r.get::<_, String>(7)?,
                        "key_id": r.get::<_, String>(8)?,
                        "mode": r.get::<_, String>(9)?,
                        "phase": r.get::<_, Option<String>>(10)?,
                        "svc": r.get::<_, bool>(11)?,
                        "queue_ms": r.get::<_, Option<i64>>(12)?,
                        "priority": r.get::<_, u8>(13)?,
                    }))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            Ok((workspaces, hosts_out, cloud_accounts, github_accounts, github_sso, oauth_summary, keys_out, items))
        })
        .await?;

    for r in &mut requests {
        let payload = r["payload"].take();
        r["state"] = policy::state(r);
        if r["status"] == "pending" {
            let id = r["id"].as_str().unwrap_or_default();
            let Ok(scope) = policy::for_record(st, r).await else {
                r["result_locked"] = json!(true);
                continue;
            };
            let Ok(raw) = scope
                .vault
                .decrypt(
                    format!("client:{id}").as_bytes(),
                    payload.as_str().unwrap_or_default(),
                )
                .await
            else {
                r["result_locked"] = json!(true);
                continue;
            };
            let mut value: Value = serde_json::from_str(&raw)?;
            if let Some(cmd) = value["command"].as_str() {
                value["command"] = json!(crate::ai::redactor::redact_sensitive(cmd));
            }
            if r["tool"] == "cloud_api_call" {
                crate::api::workspaces::redact_json(&mut value);
            }
            r["arguments"] = value;
        }
    }

    let full_key = Key {
        scopes: SCOPES.iter().map(|s| (*s).to_owned()).collect(),
        hosts: vec!["h".into()],
        visible_hosts: vec!["h".into()],
        ..Key::default()
    };
    let tool_catalog: Vec<Value> = catalog::tools(&full_key)
        .into_iter()
        .map(|t| {
            let name = t["name"].as_str().unwrap_or_default().to_owned();
            let category = if matches!(name.as_str(), "cloud_accounts_list" | "cloud_api_call") {
                "cloud"
            } else if name.starts_with("github_") {
                "github"
            } else if matches!(name.as_str(), "request_wait" | "request_status") {
                "status"
            } else {
                "host"
            };
            json!({
                "name": name,
                "scope": t["_meta"]["scope"],
                "category": category,
                "uses_ssh": catalog::uses_ssh(&name),
                "mutating": t["_meta"]["writes"],
                "description": t["description"],
            })
        })
        .collect();

    Ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "origin": origin(),
        "server_time": chrono::Utc::now().timestamp(),
        "vault_unlocked": true,
        "unattended": {
            "configured": unattended_configured,
            "ready": unattended_ready,
            "reason": unattended_reason,
        },
        "oauth": oauth_summary,
        "workspaces": workspaces,
        "hosts": hosts,
        "cloud_accounts": cloud_accounts,
        "github_accounts": github_accounts,
        "github_sso": github_sso,
        "tool_catalog": tool_catalog,
        "host_presets": {
            "readonly": {
                "label_zh": "只读监控",
                "label_en": "Read-only Monitor",
                "tools": PRESET_READONLY_TOOLS,
            },
            "standard": {
                "label_zh": "标准运维",
                "label_en": "Standard Ops",
                "tools": PRESET_STANDARD_TOOLS,
            },
            "full": {
                "label_zh": "完整执行",
                "label_en": "Full Execution",
                "tools": PRESET_FULL_TOOLS,
            },
        },
        "keys": keys,
        "requests": requests,
    }))
}

struct PreparedHostSeal {
    host_id: String,
    sealed: unattended::SealedGrant,
}

struct PreparedCloudSeal {
    owner_ws: String,
    account_id: String,
    permission_preset: String,
    allow_read: bool,
    allow_write: bool,
    allow_delete: String,
    sealed: Option<unattended::SealedGrant>,
}

struct PreparedGithubSeal {
    account_id: String,
    permission_preset: String,
    allow_read: bool,
    allow_write: bool,
    allow_delete: String,
    repo_allowlist_json: String,
    sealed: Option<unattended::SealedGrant>,
}

async fn create_key(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<SaveAccessKeyRequest>,
) -> AppResult<Json<Value>> {
    save_client_key(st, auth, None, req).await
}

async fn update_key(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path((kind, id)): Path<(String, String)>,
    Json(req): Json<SaveAccessKeyRequest>,
) -> AppResult<Json<Value>> {
    match kind.as_str() {
        "client" => save_client_key(st, auth, Some(id), req).await,
        "workspace" => save_workspace_key(st, auth, id, req).await,
        _ => Err(bad("Key kind must be 'client' or 'workspace'")),
    }
}

pub(super) async fn save_client_key(
    st: AppState,
    auth: UnlockedAuth,
    existing_id: Option<String>,
    req: SaveAccessKeyRequest,
) -> AppResult<Json<Value>> {
    save_client_key_with_consent(st, auth, existing_id, req, None).await
}

pub(super) async fn save_client_key_with_consent(
    st: AppState,
    auth: UnlockedAuth,
    existing_id: Option<String>,
    mut req: SaveAccessKeyRequest,
    consent: Option<oauth::Authorization>,
) -> AppResult<Json<Value>> {
    let is_create = existing_id.is_none();
    validate_basic_save_input(&mut req, is_create)?;

    let owner = auth.session.identity.username.clone();
    let sid = auth.session.token_hash.clone();
    let admin_epoch = auth.session.identity.grant.clone().ok_or(AppError::VaultLocked)?;
    if st.vault.epoch().await.as_deref() != Some(admin_epoch.as_str()) {
        return Err(AppError::VaultLocked);
    }

    // Normalize cloud grants and deduplicate by account_id
    let mut normalized_cloud_in: Vec<(String, String, bool, bool, String)> = Vec::new();
    let mut seen_cloud = BTreeSet::new();
    for cg in &req.cloud_grants {
        if cg.account_id.is_empty() || !seen_cloud.insert(cg.account_id.clone()) {
            continue;
        }
        let (preset, allow_read, allow_write, allow_delete) = cg.normalized()?;
        normalized_cloud_in.push((
            cg.account_id.clone(),
            preset,
            allow_read,
            allow_write,
            allow_delete,
        ));
    }

    // Normalize GitHub grants and deduplicate by account_id
    let mut normalized_github_in: Vec<(String, String, bool, bool, String, Vec<String>)> = Vec::new();
    let mut seen_github = BTreeSet::new();
    for gg in &req.github_grants {
        if gg.account_id.is_empty() || !seen_github.insert(gg.account_id.clone()) {
            continue;
        }
        let (preset, allow_read, allow_write, allow_delete, repos) = gg.normalized()?;
        normalized_github_in.push((
            gg.account_id.clone(),
            preset,
            allow_read,
            allow_write,
            allow_delete,
            repos,
        ));
    }

    let cloud_tuples_for_scope: Vec<(String, bool, bool, String)> = normalized_cloud_in
        .iter()
        .map(|(aid, _, r, w, d)| (aid.clone(), *r, *w, d.clone()))
        .collect();
    let github_tuples_for_scope: Vec<(String, bool, bool, String)> = normalized_github_in
        .iter()
        .map(|(aid, _, r, w, d, _)| (aid.clone(), *r, *w, d.clone()))
        .collect();
    let (mut scopes, tools, normalized_host_roles) = derive_scopes_and_tools(
        &req.host_ids,
        &req.host_tags,
        &req.host_preset,
        &req.host_roles,
        &cloud_tuples_for_scope,
        &github_tuples_for_scope,
    )?;

    if let Some(consent) = &consent {
        if normalized_cloud_in.len() != req.cloud_grants.len() || normalized_github_in.len() != req.github_grants.len() {
            return Err(bad("Duplicate or missing OAuth account"));
        }
        consent.limit_new_scopes(&mut scopes)?;
    }

    let mut access_obj = Access {
        host_tags: req.host_tags.clone(),
        tools,
        actions: req.actions.clone(),
        priority: req.priority,
        ..Access::default()
    };
    let preview_key = Key {
        scopes: scopes.clone(),
        access: access_obj.clone(),
        ..Key::default()
    };
    let effective_direct = req.direct && preview_key.writable();
    access_obj.validate(&req.host_ids, &scopes, effective_direct)?;

    let key_id = existing_id
        .clone()
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let unattended_mode = req.run_mode == "unattended";
    if unattended_mode && unattended::root(&st).await.is_err() {
        return Err(AppError::Structured {
            status: StatusCode::PRECONDITION_REQUIRED,
            code: "UNATTENDED_NOT_READY".into(),
            message: "Server [unattended] key_file is not mounted or not ready. Configure [unattended] or choose manual mode.".into(),
            details: json!({"configured": unattended::configured(), "ready": false}),
        });
    }

    // Pre-read & validate workspace isolation, hosts, fingerprints, and cloud accounts outside sealing
    let ws_id = req.workspace_id.clone();
    let owner_check = owner.clone();
    let host_ids_check = req.host_ids.clone();
    let cloud_check = normalized_cloud_in.clone();
    let github_ids_check: Vec<_> = normalized_github_in
        .iter()
        .map(|(aid, _, _, write, delete, _)| (aid.clone(), *write, delete != "deny"))
        .collect();
    let confirm_map: HashMap<String, (String, String)> = req
        .confirm_fingerprints
        .iter()
        .map(|c| {
            (
                c.host_id.clone(),
                (c.algorithm.trim().to_owned(), c.fingerprint.trim().to_owned()),
            )
        })
        .collect();
    let confirm_map_check = confirm_map.clone();
    let existing_check = existing_id.clone();
    let version_check = req.version;

    let (hosts_to_seal, cloud_to_seal, existing_version, confirm_host_coords) = st
        .db
        .with_conn(move |c| {
            verify_admin_workspace_manage(c, &owner_check, &ws_id)?;
            let mut cur_ver = 0i64;
            if let Some(ref kid) = existing_check {
                let existing = load(c, kid, true).map_err(|_| denied())?;
                if existing.owner != owner_check {
                    return Err(denied());
                }
                if version_check.is_some_and(|v| v != existing.access.version) {
                    return Err(stale());
                }
                cur_ver = existing.access.version;
            }
            let mut host_entries: Vec<(HostRecord, Option<String>)> = Vec::new();
            let mut coords: HashMap<String, (String, u16)> = HashMap::new();
            for hid in &host_ids_check {
                verify_host_in_workspace(c, &ws_id, hid)?;
                let hrec: HostRecord = c.query_row(
                    "SELECT id, name, hostname, port, username, auth_type, encrypted_password, \
                            encrypted_private_key, encrypted_passphrase, jump_host_id, tags, notes, created_at, updated_at \
                     FROM hosts WHERE id=?",
                    [hid],
                    |r| {
                        let tags_raw: String = r.get(10)?;
                        let auth_str: String = r.get(5)?;
                        Ok(HostRecord {
                            id: r.get(0)?,
                            name: r.get(1)?,
                            hostname: r.get(2)?,
                            port: r.get(3)?,
                            username: r.get(4)?,
                            auth_type: if auth_str == "private_key" {
                                crate::db::models::AuthType::PrivateKey
                            } else {
                                crate::db::models::AuthType::Password
                            },
                            encrypted_password: r.get(6)?,
                            encrypted_private_key: r.get(7)?,
                            encrypted_passphrase: r.get(8)?,
                            jump_host_id: r.get(9)?,
                            tags: serde_json::from_str(&tags_raw).unwrap_or_default(),
                            notes: r.get(11)?,
                            created_at: r.get(12)?,
                            updated_at: r.get(13)?,
                        })
                    },
                )?;
                let known_fp: Option<String> = c
                    .query_row(
                        "SELECT fingerprint FROM known_hosts WHERE hostname=? AND port=?",
                        params![hrec.hostname, hrec.port],
                        |r| r.get(0),
                    )
                    .optional()?;
                coords.insert(hrec.id.clone(), (hrec.hostname.clone(), hrec.port));
                let effective_fp = confirm_map_check
                    .get(hid)
                    .map(|(_, fp)| fp.clone())
                    .or(known_fp);
                host_entries.push((hrec, effective_fp));
            }

            let mut cloud_entries = Vec::new();
            for (aid, preset, allow_read, allow_write, allow_delete) in cloud_check {
                let acct = load_account_for_sealing(c, &ws_id, &aid)?;
                if ws_id=="personal" && acct.owner_ws=="personal" && !cloud_owner(c,&aid,&owner_check)? {
                    return Err(denied());
                }
                if allow_write && acct.shared_allow_write == Some(false) {
                    return Err(AppError::Structured {
                        status: StatusCode::FORBIDDEN,
                        code: "CLIENT_SCOPE".into(),
                        message: format!(
                            "Shared cloud account '{}' is read-only in workspace '{}'",
                            acct.name, ws_id
                        ),
                        details: json!({"account_id": acct.account_id, "workspace_id": ws_id}),
                    });
                }
                cloud_entries.push((acct, preset, allow_read, allow_write, allow_delete));
            }
            for (gid,write,delete) in &github_ids_check {
                github::require_active_account(c, gid)?;
                if ws_id=="personal" {require_github_owner(c,gid,&owner_check)?;}
                require_github_binding(c,&ws_id,gid,*write,*delete)?;
                let exists: bool = c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM project_keys WHERE id=? AND kind='github')",
                    [gid],
                    |r| r.get(0),
                )?;
                if !exists {
                    return Err(AppError::NotFound(format!("Unknown GitHub account_id: {gid}")));
                }
            }
            Ok((host_entries, cloud_entries, cur_ver, coords))
        })
        .await?;

    // Pre-seal SSH grants & cloud grants outside the DB write transaction
    let mut prepared_hosts: Vec<PreparedHostSeal> = Vec::new();
    let mut missing_fingerprints: Vec<Value> = Vec::new();
    if unattended_mode {
        for (hrec, effective_fp) in &hosts_to_seal {
            let role = normalized_host_roles.get(&hrec.id);
            let needs_ssh = role
                .map(|r| host_role_tools(r).iter().any(|t| catalog::uses_ssh(t)))
                .unwrap_or(true);
            if !needs_ssh {
                continue;
            }
            if hrec.jump_host_id.is_some() {
                return Err(AppError::BadRequest(format!(
                    "Host '{}' uses a jump host and cannot be delegated for unattended SSH. Choose manual mode or remove SSH tools on this host.",
                    hrec.name
                )));
            }
            let Some(fp) = effective_fp.as_deref().filter(|s| !s.is_empty()) else {
                missing_fingerprints.push(json!({
                    "host_id": hrec.id,
                    "name": hrec.name,
                    "hostname": hrec.hostname,
                    "port": hrec.port,
                    "status": "unverified",
                }));
                continue;
            };
            let sealed = unattended::seal_host_grant(&st, &key_id, hrec, fp).await?;
            prepared_hosts.push(PreparedHostSeal {
                host_id: hrec.id.clone(),
                sealed,
            });
        }
        if !missing_fingerprints.is_empty() {
            return Err(AppError::Structured {
                status: StatusCode::CONFLICT,
                code: "FINGERPRINT_CONFIRMATION_REQUIRED".into(),
                message: "Confirm SSH host fingerprints before enabling unattended mode".into(),
                details: json!({"hosts": missing_fingerprints}),
            });
        }
    }

    let mut prepared_clouds: Vec<PreparedCloudSeal> = Vec::new();
    for (acct, preset, allow_read, allow_write, allow_delete) in cloud_to_seal {
        let sealed = if unattended_mode {
            let plain = st
                .vault
                .decrypt(acct.aad.as_bytes(), &acct.encrypted)
                .await?;
            Some(
                unattended::seal_cloud_grant(
                    &st,
                    "client",
                    &key_id,
                    &req.workspace_id,
                    &acct.owner_ws,
                    &acct.account_id,
                    &acct.aad,
                    &acct.encrypted,
                    &plain,
                )
                .await?,
            )
        } else {
            None
        };
        prepared_clouds.push(PreparedCloudSeal {
            owner_ws: acct.owner_ws,
            account_id: acct.account_id,
            permission_preset: preset,
            allow_read,
            allow_write,
            allow_delete,
            sealed,
        });
    }

    let mut prepared_githubs: Vec<PreparedGithubSeal> = Vec::new();
    for (aid, preset, allow_read, allow_write, allow_delete, repos) in normalized_github_in {
        let sealed = if unattended_mode {
            let mat = github::load_github_account_for_sealing(&st, &aid).await?;
            Some(
                unattended::seal_github_grant(
                    &st,
                    "client",
                    &key_id,
                    &mat.account_id,
                    &mat.aad,
                    &mat.encrypted,
                    &mat.app_fingerprint,
                    &mat.plain_json,
                )
                .await?,
            )
        } else {
            None
        };
        prepared_githubs.push(PreparedGithubSeal {
            account_id: aid,
            permission_preset: preset,
            allow_read,
            allow_write,
            allow_delete,
            repo_allowlist_json: json!(repos).to_string(),
            sealed,
        });
    }

    // Re-check vault remained on same unlocked epoch before atomic DB commit
    if st.vault.epoch().await.as_deref() != Some(admin_epoch.as_str()) {
        return Err(AppError::VaultLocked);
    }

    let new_token = is_create.then(|| {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        format!("olk_{}", URL_SAFE_NO_PAD.encode(bytes))
    });
    let new_hint = new_token.as_ref().map(|t| t[..11].to_owned());
    let new_digest = new_token.as_deref().map(hash_session_token);
    let kid_tx = key_id.clone();
    let owner_tx = owner.clone();
    let run_mode_out = req.run_mode.clone();
    let next_policy = Key { scopes: scopes.clone(), access: access_obj.clone(), ..Key::default() };
    let ssh_grants_count = prepared_hosts.len();
    let cloud_grants_count = prepared_clouds
        .iter()
        .filter(|c| c.sealed.is_some())
        .count();
    let github_grants_count = prepared_githubs
        .iter()
        .filter(|g| g.sealed.is_some())
        .count();

    let (new_version, saved_tools) = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            if !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM identities i JOIN sessions s ON s.token_hash=i.token \
                 JOIN users u USING(username) \
                 WHERE i.token=? AND i.username=? AND i.grant_epoch=? \
                 AND u.role='admin' AND u.disabled=0 AND unixepoch(s.expires_at)>unixepoch())",
                params![sid, owner_tx, admin_epoch],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(unauthorized());
            }

            verify_admin_workspace_manage(&tx,&owner_tx,&req.workspace_id)?;
            for scope in &scopes {
                if is_cloud_scope(scope) || is_github_scope(scope) {
                    iam_check(&tx,&req.workspace_id,&owner_tx,scope,None)?;
                }
            }
            for hid in &req.host_ids {
                let role=normalized_host_roles.get(hid).ok_or_else(denied)?;
                let execute=host_role_tools(role).iter().any(|op|catalog::requires_execution(op));
                iam::host(&tx,&owner_tx,&req.workspace_id,hid,execute)?;
            }
            let mut prior = None;
            // Apply any batch-confirmed TOFU fingerprints inside the same transaction
            let now_rfc = chrono::Utc::now().to_rfc3339();
            for (hid, (algo, fp)) in &confirm_map {
                if let Some((hostname, port)) = confirm_host_coords.get(hid) {
                    tx.execute(
                        "INSERT INTO known_hosts(hostname, port, algorithm, fingerprint, first_seen_at, last_seen_at) \
                         VALUES(?,?,?,?,?,?) \
                         ON CONFLICT(hostname, port) DO UPDATE SET algorithm=excluded.algorithm, fingerprint=excluded.fingerprint, last_seen_at=excluded.last_seen_at",
                        params![hostname, port, algo, fp, now_rfc, now_rfc],
                    )?;
                }
            }

            let next_ver = if is_create {
                let n: i64 = tx.query_row(
                    "SELECT count(*) FROM client_keys WHERE owner=? AND expires>unixepoch() AND revoked IS NULL",
                    [&owner_tx],
                    |r| r.get(0),
                )?;
                if n >= 40 {
                    return Err(bad("Revoke unused keys before creating more"));
                }
                tx.execute(
                    "INSERT INTO client_keys(id,owner,name,digest,hint,scopes,direct,expires) \
                     VALUES(?,?,?,?,?,?,?,unixepoch()+?*86400)",
                    params![
                        kid_tx,
                        owner_tx,
                        req.name,
                        new_digest.unwrap(),
                        new_hint.unwrap(),
                        json!(scopes).to_string(),
                        effective_direct,
                        req.days.unwrap_or(30)
                    ],
                )?;
                access_obj.version = 1;
                access_obj.save(&tx, &kid_tx)?;
                for hid in &req.host_ids {
                    if tx.execute(
                        "INSERT INTO client_targets SELECT ?, id FROM hosts WHERE id=?",
                        params![kid_tx, hid],
                    )? != 1
                    {
                        return Err(bad("Unknown host"));
                    }
                }
                audit(&tx, &kid_tx, &owner_tx, "key.create", None, "ok")?;
                1
            } else {
                let cur = load(&tx, &kid_tx, true).map_err(|_| denied())?;
                if cur.owner != owner_tx || cur.access.version != existing_version {
                    return Err(stale());
                }
                access_obj.serial = cur.access.serial;
                access_obj.disabled = cur.access.disabled;
                access_obj.version = cur.access.version + 1;
                verify_admin_workspace_manage(&tx,&owner_tx,&cur.profile.workspace_id)?;
                prior = Some(cur);
                access_obj.save(&tx, &kid_tx)?;
                tx.execute("DELETE FROM client_previous WHERE key_id=?", [&kid_tx])?;
                // Updating generation automatically triggers cleanup of old client_ssh_grants.
                tx.execute(
                    "UPDATE client_keys SET name=?, scopes=?, direct=?, generation=generation+1, \
                     expires=coalesce(unixepoch()+?*86400, expires), turbo_until=NULL, turbo_epoch=NULL \
                     WHERE id=?",
                    params![
                        req.name,
                        json!(scopes).to_string(),
                        effective_direct,
                        req.days,
                        kid_tx
                    ],
                )?;
                tx.execute(
                    "UPDATE project_releases SET session_hash=NULL WHERE status='planned' AND session_hash=?",
                    [format!("client:{kid_tx}")],
                )?;
                tx.execute("DELETE FROM client_targets WHERE key_id=?", [&kid_tx])?;
                for hid in &req.host_ids {
                    if tx.execute(
                        "INSERT INTO client_targets SELECT ?, id FROM hosts WHERE id=?",
                        params![kid_tx, hid],
                    )? != 1
                    {
                        return Err(bad("Unknown host"));
                    }
                }
                audit(&tx, &kid_tx, &owner_tx, "key.access_center_save", None, "ok")?;
                access_obj.version
            };

            // Save Access Center profile
            let host_preset_saved = if matches!(req.host_preset.as_str(), "readonly" | "standard" | "full" | "custom") {
                req.host_preset.as_str()
            } else {
                "custom"
            };
            tx.execute(
                "INSERT INTO access_key_profiles(key_kind,key_id,workspace_id,note,run_mode,host_preset,host_roles_json,cloud_scope_mode,guardrails_json,updated_at) \
                 VALUES('client',?,?,?,?,?,?,'explicit',?,unixepoch()) \
                 ON CONFLICT(key_kind,key_id) DO UPDATE SET \
                 workspace_id=excluded.workspace_id, note=excluded.note, run_mode=excluded.run_mode, \
                 host_preset=excluded.host_preset, host_roles_json=excluded.host_roles_json, \
                 cloud_scope_mode='explicit', guardrails_json=excluded.guardrails_json, updated_at=unixepoch()",
                params![
                    kid_tx,
                    req.workspace_id,
                    req.note,
                    req.run_mode,
                    host_preset_saved,
                    serde_json::to_string(&normalized_host_roles)?,
                    serde_json::to_string(&req.guardrails)?,
                ],
            )?;

            // Atomically reconcile SSH grants & result grants (all unchecked hosts already removed)
            tx.execute("DELETE FROM client_ssh_grants WHERE key_id=?", [&kid_tx])?;
            tx.execute("DELETE FROM client_result_grants WHERE key_id=?", [&kid_tx])?;
            if unattended_mode {
                for ph in prepared_hosts {
                    tx.execute(
                        "INSERT INTO client_ssh_grants(key_id,host_id,generation,epoch,binding,sealed,locked,updated) \
                         VALUES(?,?,?,?,?,?,0,unixepoch())",
                        params![
                            kid_tx,
                            ph.host_id,
                            ph.sealed.generation,
                            ph.sealed.epoch,
                            ph.sealed.binding,
                            ph.sealed.sealed,
                        ],
                    )?;
                }
                for hid in &req.host_ids {
                    let gid = format!("svc-res-{}", Uuid::new_v4());
                    tx.execute(
                        "INSERT INTO client_result_grants(key_id,host_id,grant_id,locked,updated) VALUES(?,?,?,0,unixepoch())",
                        params![kid_tx, hid, gid],
                    )?;
                }
            }

            // Atomically reconcile per-key cloud grants (unchecked accounts purged with zero zombies)
            tx.execute(
                "DELETE FROM access_key_cloud_grants WHERE key_kind='client' AND key_id=?",
                [&kid_tx],
            )?;
            for pc in prepared_clouds {
                let live=load_account_for_sealing(&tx,&req.workspace_id,&pc.account_id)?;
                if req.workspace_id=="personal" && live.owner_ws=="personal" && !cloud_owner(&tx,&pc.account_id,&owner_tx)? {
                    return Err(denied());
                }
                if live.owner_ws!=pc.owner_ws || (pc.allow_write && live.shared_allow_write==Some(false)) {
                    return Err(denied());
                }
                let (gen_id, epoch, binding, sealed) = match pc.sealed {
                    Some(s) => (Some(s.generation), Some(s.epoch), Some(s.binding), Some(s.sealed)),
                    None => (None, None, None, None),
                };
                tx.execute(
                    "INSERT INTO access_key_cloud_grants(key_kind,key_id,owner_ws,account_id,permission_preset,allow_read,allow_write,allow_delete,generation,epoch,binding,sealed,updated_at) \
                     VALUES('client',?,?,?,?,?,?,?,?,?,?,?,unixepoch())",
                    params![
                        kid_tx,
                        pc.owner_ws,
                        pc.account_id,
                        pc.permission_preset,
                        pc.allow_read,
                        pc.allow_write,
                        pc.allow_delete,
                        gen_id,
                        epoch,
                        binding,
                        sealed,
                    ],
                )?;
            }

            // Atomically reconcile per-key GitHub grants (unchecked accounts purged with zero zombies)
            tx.execute(
                "DELETE FROM access_key_github_grants WHERE key_kind='client' AND key_id=?",
                [&kid_tx],
            )?;
            for pg in prepared_githubs {
                github::require_active_account(&tx,&pg.account_id)?;
                require_key_github_binding(&tx,"client",&kid_tx,&pg.account_id,pg.allow_write,pg.allow_delete!="deny")?;
                let (gen_id, epoch, binding, sealed) = match pg.sealed {
                    Some(s) => (Some(s.generation), Some(s.epoch), Some(s.binding), Some(s.sealed)),
                    None => (None, None, None, None),
                };
                tx.execute(
                    "INSERT INTO access_key_github_grants(key_kind,key_id,account_id,permission_preset,allow_read,allow_write,allow_delete,repo_allowlist_json,generation,epoch,binding,sealed,updated_at) \
                     VALUES('client',?,?,?,?,?,?,?,?,?,?,?,unixepoch())",
                    params![
                        kid_tx,
                        pg.account_id,
                        pg.permission_preset,
                        if pg.allow_read { 1 } else { 0 },
                        if pg.allow_write { 1 } else { 0 },
                        pg.allow_delete,
                        pg.repo_allowlist_json,
                        gen_id,
                        epoch,
                        binding,
                        sealed,
                    ],
                )?;
            }

            let saved_tools=iam::capture(&tx,&kid_tx,&next_policy,prior)?;
            if let Some(consent) = consent {
                consent.save(&tx, &kid_tx)?;
            }
            tx.commit()?;
            Ok((next_ver,saved_tools))
        })
        .await?;

    st.unattended.revoke(&key_id).await;
    actions::notify();

    let mut resp = json!({
        "ok": true,
        "kind": "client",
        "id": key_id,
        "version": new_version,
        "run_mode": run_mode_out,
        "effective_tools": saved_tools,
        "ssh_grants_count": ssh_grants_count,
        "cloud_grants_count": cloud_grants_count,
        "github_grants_count": github_grants_count,
    });
    if let Some(tok) = new_token {
        resp["token"] = json!(tok);
    }
    Ok(Json(resp))
}

async fn save_workspace_key(
    st: AppState,
    auth: UnlockedAuth,
    key_id: String,
    mut req: SaveAccessKeyRequest,
) -> AppResult<Json<Value>> {
    validate_basic_save_input(&mut req, false)?;
    let owner = auth.session.identity.username.clone();
    let admin_epoch = auth.session.identity.grant.clone().ok_or(AppError::VaultLocked)?;
    if st.vault.epoch().await.as_deref() != Some(admin_epoch.as_str()) {
        return Err(AppError::VaultLocked);
    }
    let unattended_mode = req.run_mode == "unattended";
    if unattended_mode && unattended::root(&st).await.is_err() {
        return Err(AppError::Structured {
            status: StatusCode::PRECONDITION_REQUIRED,
            code: "UNATTENDED_NOT_READY".into(),
            message: "Server [unattended] key_file is not mounted or not ready.".into(),
            details: json!({"configured": unattended::configured(), "ready": false}),
        });
    }

    let mut normalized_cloud_in: Vec<(String, String, bool, bool, String)> = Vec::new();
    let mut seen_cloud = BTreeSet::new();
    for cg in &req.cloud_grants {
        if cg.account_id.is_empty() || !seen_cloud.insert(cg.account_id.clone()) {
            continue;
        }
        let (preset, allow_read, allow_write, allow_delete) = cg.normalized()?;
        normalized_cloud_in.push((
            cg.account_id.clone(),
            preset,
            allow_read,
            allow_write,
            allow_delete,
        ));
    }

    let mut normalized_github_in: Vec<(String, String, bool, bool, String, Vec<String>)> = Vec::new();
    let mut seen_github = BTreeSet::new();
    for gg in &req.github_grants {
        if gg.account_id.is_empty() || !seen_github.insert(gg.account_id.clone()) {
            continue;
        }
        let (preset, allow_read, allow_write, allow_delete, repos) = gg.normalized()?;
        normalized_github_in.push((
            gg.account_id.clone(),
            preset,
            allow_read,
            allow_write,
            allow_delete,
            repos,
        ));
    }

    let kid_r = key_id.clone();
    let owner_r = owner.clone();
    let ver_check = req.version;
    let cloud_check = normalized_cloud_in.clone();
    let github_ids_check: Vec<_> = normalized_github_in
        .iter()
        .map(|(aid, _, _, write, delete, _)| (aid.clone(), *write, delete != "deny"))
        .collect();

    let (ws_id, service_id, cur_ver, cur_perms, cur_groups, cloud_to_seal) = st
        .db
        .with_conn(move |c| {
            let (ws, svc_id, ver, perms_raw, groups_raw): (String, String, i64, String, String) = c
                .query_row(
                    "SELECT ws, service_id, version, permissions, group_ids FROM ws_keys WHERE id=? AND revoked IS NULL",
                    [&kid_r],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?
                .ok_or_else(|| AppError::NotFound("Workspace key not found".into()))?;
            verify_admin_workspace_manage(c, &owner_r, &ws)?;
            if ver_check.is_some_and(|v| v != ver) {
                return Err(stale());
            }
            let cur_perms: Vec<String> = serde_json::from_str(&perms_raw).unwrap_or_default();
            let cur_groups: Vec<String> = serde_json::from_str(&groups_raw).unwrap_or_default();
            let mut cloud_entries = Vec::new();
            for (aid, preset, allow_read, allow_write, allow_delete) in cloud_check {
                let acct = load_account_for_sealing(c, &ws, &aid)?;
                if ws=="personal" && acct.owner_ws=="personal" && !cloud_owner(c,&aid,&owner_r)? {
                    return Err(denied());
                }
                if allow_write && acct.shared_allow_write == Some(false) {
                    return Err(AppError::Structured {
                        status: StatusCode::FORBIDDEN,
                        code: "CLIENT_SCOPE".into(),
                        message: format!(
                            "Shared cloud account '{}' is read-only in workspace '{}'",
                            acct.name, ws
                        ),
                        details: json!({"account_id": acct.account_id, "workspace_id": ws}),
                    });
                }
                cloud_entries.push((acct, preset, allow_read, allow_write, allow_delete));
            }
            for (gid,write,delete) in &github_ids_check {
                github::require_active_account(c, gid)?;
                if ws=="personal" {require_github_owner(c,gid,&owner_r)?;}
                require_github_binding(c,&ws,gid,*write,*delete)?;
                let exists: bool = c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM project_keys WHERE id=? AND kind='github')",
                    [gid],
                    |r| r.get(0),
                )?;
                if !exists {
                    return Err(AppError::NotFound(format!("Unknown GitHub account_id: {gid}")));
                }
            }
            Ok((ws, svc_id, ver, cur_perms, cur_groups, cloud_entries))
        })
        .await?;

    let mut prepared_clouds: Vec<PreparedCloudSeal> = Vec::new();
    let mut any_cloud_read = false;
    let mut any_cloud_write = false;
    for (acct, preset, allow_read, allow_write, allow_delete) in cloud_to_seal {
        if allow_read {
            any_cloud_read = true;
        }
        if allow_write {
            any_cloud_write = true;
        }
        let sealed = if unattended_mode {
            let plain = st
                .vault
                .decrypt(acct.aad.as_bytes(), &acct.encrypted)
                .await?;
            Some(
                unattended::seal_cloud_grant(
                    &st,
                    "workspace",
                    &key_id,
                    &ws_id,
                    &acct.owner_ws,
                    &acct.account_id,
                    &acct.aad,
                    &acct.encrypted,
                    &plain,
                )
                .await?,
            )
        } else {
            None
        };
        prepared_clouds.push(PreparedCloudSeal {
            owner_ws: acct.owner_ws,
            account_id: acct.account_id,
            permission_preset: preset,
            allow_read,
            allow_write,
            allow_delete,
            sealed,
        });
    }

    let mut prepared_githubs: Vec<PreparedGithubSeal> = Vec::new();
    let mut any_github_read = false;
    let mut any_github_write = false;
    for (aid, preset, allow_read, allow_write, allow_delete, repos) in normalized_github_in {
        if allow_read {
            any_github_read = true;
        }
        if allow_write {
            any_github_write = true;
        }
        let sealed = if unattended_mode {
            let mat = github::load_github_account_for_sealing(&st, &aid).await?;
            Some(
                unattended::seal_github_grant(
                    &st,
                    "workspace",
                    &key_id,
                    &mat.account_id,
                    &mat.aad,
                    &mat.encrypted,
                    &mat.app_fingerprint,
                    &mat.plain_json,
                )
                .await?,
            )
        } else {
            None
        };
        prepared_githubs.push(PreparedGithubSeal {
            account_id: aid,
            permission_preset: preset,
            allow_read,
            allow_write,
            allow_delete,
            repo_allowlist_json: json!(repos).to_string(),
            sealed,
        });
    }

    let mut next_perms: BTreeSet<String> = if req.workspace_permissions.is_empty() {
        cur_perms.into_iter().collect()
    } else {
        req.workspace_permissions.iter().cloned().collect()
    };
    if any_cloud_read {
        next_perms.insert("cloud.read".into());
    } else {
        next_perms.remove("cloud.read");
    }
    if any_cloud_write {
        next_perms.insert("cloud.read".into());
        next_perms.insert("cloud.write".into());
    } else {
        next_perms.remove("cloud.write");
    }
    if any_github_read {
        next_perms.insert("github.read".into());
    } else {
        next_perms.remove("github.read");
    }
    if any_github_write {
        next_perms.insert("github.read".into());
        next_perms.insert("github.write".into());
    } else {
        next_perms.remove("github.write");
    }
    if next_perms.is_empty() {
        return Err(bad("A workspace key needs an explicit permission"));
    }
    let next_perms_vec: Vec<String> = next_perms.into_iter().collect();
    let next_groups = if req.workspace_group_ids.is_empty() {
        cur_groups
    } else {
        req.workspace_group_ids.clone()
    };
    let cloud_grants_count = prepared_clouds
        .iter()
        .filter(|c| c.sealed.is_some())
        .count();
    let github_grants_count = prepared_githubs
        .iter()
        .filter(|g| g.sealed.is_some())
        .count();

    let kid_tx = key_id.clone();
    let ws_tx = ws_id.clone();
    let run_mode_out = req.run_mode.clone();
    let perms_out = next_perms_vec.clone();
    let next_ver = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            crate::api::control::verify_session(&tx,&auth)?;
            verify_admin_workspace_manage(&tx,&owner,&ws_tx)?;
            if ws_tx!=req.workspace_id {return Err(denied());}
            // Validate against the existing service ceiling. Editing a key
            // must never grant additional permissions to its service account.
            let (permissions,groups):(String,String)=tx.query_row(
                "SELECT permissions,group_ids FROM ws_services WHERE ws=? AND id=? AND disabled=0",
                params![ws_tx,service_id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or_else(denied)?;
            let cap:BTreeSet<String>=serde_json::from_str(&permissions).map_err(|_|denied())?;
            let allowed_groups:BTreeSet<String>=serde_json::from_str(&groups).map_err(|_|denied())?;
            if next_perms_vec.iter().any(|p|!cap.contains(p)) || next_groups.is_empty()
                || next_groups.iter().any(|g|!allowed_groups.contains(g))
                || (req.host_ids.is_empty() && next_perms_vec.iter().any(|p|p=="plan.create")) {
                return Err(denied());
            }
            for perm in &next_perms_vec {
                if is_cloud_scope(perm) || is_github_scope(perm) {
                    iam_check(&tx,&ws_tx,&owner,perm,None)?;
                }
            }
            for hid in &req.host_ids {
                iam::host(&tx,&owner,&ws_tx,hid,next_perms_vec.iter().any(|p|p=="plan.create"))?;
                let group:String=tx.query_row("SELECT group_id FROM ws_resources WHERE ws=? AND kind='host' AND external_id=?",
                        params![ws_tx,hid], |r|r.get(0)).optional()?.ok_or_else(denied)?;
                if !next_groups.contains(&group) {return Err(denied());}
            }
            let expires_expr = req
                .days
                .map(|d| chrono::Utc::now().timestamp() + (d as i64) * 86400);
            if tx.execute(
                "UPDATE ws_keys SET name=?, permissions=?, group_ids=?, host_ids=?, \
                 expires=coalesce(?, expires), version=version+1, previous=NULL, overlap_until=NULL \
                 WHERE ws=? AND id=? AND version=?",
                params![
                    req.name,
                    json!(next_perms_vec).to_string(),
                    json!(next_groups).to_string(),
                    json!(req.host_ids).to_string(),
                    expires_expr,
                    ws_tx,
                    kid_tx,
                    cur_ver,
                ],
            )? != 1
            {
                return Err(stale());
            }
            tx.execute(
                "INSERT INTO access_key_profiles(key_kind,key_id,workspace_id,note,run_mode,host_preset,host_roles_json,cloud_scope_mode,guardrails_json,updated_at) \
                 VALUES('workspace',?,?,?,?,'custom','{}','explicit',?,unixepoch()) \
                 ON CONFLICT(key_kind,key_id) DO UPDATE SET \
                 workspace_id=excluded.workspace_id, note=excluded.note, run_mode=excluded.run_mode, \
                 cloud_scope_mode='explicit', guardrails_json=excluded.guardrails_json, updated_at=unixepoch()",
                params![
                    kid_tx,
                    ws_tx,
                    req.note,
                    req.run_mode,
                    serde_json::to_string(&req.guardrails)?,
                ],
            )?;
            tx.execute(
                "DELETE FROM access_key_cloud_grants WHERE key_kind='workspace' AND key_id=?",
                [&kid_tx],
            )?;
            for pc in prepared_clouds {
                let live=load_account_for_sealing(&tx,&ws_tx,&pc.account_id)?;
                if ws_tx=="personal" && live.owner_ws=="personal" && !cloud_owner(&tx,&pc.account_id,&owner)? {
                    return Err(denied());
                }
                if live.owner_ws!=pc.owner_ws || (pc.allow_write && live.shared_allow_write==Some(false)) {
                    return Err(denied());
                }
                let (gen_id, epoch, binding, sealed) = match pc.sealed {
                    Some(s) => (Some(s.generation), Some(s.epoch), Some(s.binding), Some(s.sealed)),
                    None => (None, None, None, None),
                };
                tx.execute(
                    "INSERT INTO access_key_cloud_grants(key_kind,key_id,owner_ws,account_id,permission_preset,allow_read,allow_write,allow_delete,generation,epoch,binding,sealed,updated_at) \
                     VALUES('workspace',?,?,?,?,?,?,?,?,?,?,?,unixepoch())",
                    params![
                        kid_tx,
                        pc.owner_ws,
                        pc.account_id,
                        pc.permission_preset,
                        pc.allow_read,
                        pc.allow_write,
                        pc.allow_delete,
                        gen_id,
                        epoch,
                        binding,
                        sealed,
                    ],
                )?;
            }
            tx.execute(
                "DELETE FROM access_key_github_grants WHERE key_kind='workspace' AND key_id=?",
                [&kid_tx],
            )?;
            for pg in prepared_githubs {
                github::require_active_account(&tx,&pg.account_id)?;
                if ws_tx=="personal" {require_github_owner(&tx,&pg.account_id,&owner)?;}
                require_key_github_binding(&tx,"workspace",&kid_tx,&pg.account_id,pg.allow_write,pg.allow_delete!="deny")?;
                let (gen_id, epoch, binding, sealed) = match pg.sealed {
                    Some(s) => (Some(s.generation), Some(s.epoch), Some(s.binding), Some(s.sealed)),
                    None => (None, None, None, None),
                };
                tx.execute(
                    "INSERT INTO access_key_github_grants(key_kind,key_id,account_id,permission_preset,allow_read,allow_write,allow_delete,repo_allowlist_json,generation,epoch,binding,sealed,updated_at) \
                     VALUES('workspace',?,?,?,?,?,?,?,?,?,?,?,unixepoch())",
                    params![
                        kid_tx,
                        pg.account_id,
                        pg.permission_preset,
                        if pg.allow_read { 1 } else { 0 },
                        if pg.allow_write { 1 } else { 0 },
                        pg.allow_delete,
                        pg.repo_allowlist_json,
                        gen_id,
                        epoch,
                        binding,
                        sealed,
                    ],
                )?;
            }
            audit(&tx, &kid_tx, &owner, "workspace_key.access_center_save", None, "ok")?;
            tx.commit()?;
            Ok(cur_ver + 1)
        })
        .await?;

    let mut scopes = Vec::new();
    if perms_out.iter().any(|p| p == "cloud.read") {
        scopes.push("cloud.read".into());
    }
    if perms_out.iter().any(|p| p == "cloud.write") {
        scopes.push("cloud.write".into());
    }
    if perms_out.iter().any(|p| p == "github.read") {
        scopes.push("github.read".into());
    }
    if perms_out.iter().any(|p| p == "github.write") {
        scopes.push("github.write".into());
    }
    let eff_preview = Key {
        workspace_proof: Some("preview".into()),
        scopes,
        ..Key::default()
    };

    Ok(Json(json!({
        "ok": true,
        "kind": "workspace",
        "id": key_id,
        "version": next_ver,
        "run_mode": run_mode_out,
        "effective_tools": catalog::effective_tools(&eff_preview),
        "ssh_grants_count": 0,
        "cloud_grants_count": cloud_grants_count,
        "github_grants_count": github_grants_count,
    })))
}

#[derive(Deserialize)]
struct KeyLifecycleAction {
    action: String, // "rotate" | "end_overlap" | "disable" | "enable" | "revoke" | "delete"
    version: Option<i64>,
    #[serde(default)]
    grace_seconds: u32,
}

async fn key_action(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path((kind, id)): Path<(String, String)>,
    Json(req): Json<KeyLifecycleAction>,
) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username.clone();
    let admin_epoch = auth.session.identity.grant.clone().ok_or(AppError::VaultLocked)?;
    if st.vault.epoch().await.as_deref() != Some(admin_epoch.as_str()) {
        return Err(AppError::VaultLocked);
    }

    if kind == "client" {
        match req.action.as_str() {
            "rotate" => {
                if req.grace_seconds > 3600 {
                    return Err(bad("Grace period must be 0..=3600 seconds"));
                }
                let mut bytes = [0u8; 32];
                rand::rng().fill_bytes(&mut bytes);
                let token = format!("olk_{}", URL_SAFE_NO_PAD.encode(bytes));
                let hint = token[..11].to_owned();
                let digest = hash_session_token(&token);
                let kid = id.clone();
                let grace = req.grace_seconds;
                let ver = req.version;

                // If immediate rotation (grace == 0) on an unattended key, pre-seal SSH grants so unattended mode survives seamlessly!
                let (re_seal_hosts, _) = if grace == 0 {
                    let kid_r = id.clone();
                    let owner_r = owner.clone();
                    st.db
                        .with_conn(move |c| {
                            let k = load(c, &kid_r, true).map_err(|_| denied())?;
                            if k.owner != owner_r {
                                return Err(denied());
                            }
                            let profile = load_profile(c, "client", &kid_r)?;
                            if profile.run_mode != "unattended" {
                                return Ok((vec![], false));
                            }
                            let mut list = Vec::new();
                            for hid in &k.hosts {
                                let has_grant: bool = c.query_row(
                                    "SELECT EXISTS(SELECT 1 FROM client_ssh_grants WHERE key_id=? AND host_id=?)",
                                    params![kid_r, hid],
                                    |r| r.get(0),
                                )?;
                                if !has_grant {
                                    continue;
                                }
                                let hrec: Option<(HostRecord, Option<String>)> = c
                                    .query_row(
                                        "SELECT h.id, h.name, h.hostname, h.port, h.username, h.auth_type, \
                                                h.encrypted_password, h.encrypted_private_key, h.encrypted_passphrase, \
                                                h.jump_host_id, h.tags, h.notes, h.created_at, h.updated_at, k.fingerprint \
                                         FROM hosts h LEFT JOIN known_hosts k ON k.hostname=h.hostname AND k.port=h.port \
                                         WHERE h.id=?",
                                        [hid],
                                        |r| {
                                            let tags_raw: String = r.get(10)?;
                                            let auth_str: String = r.get(5)?;
                                            Ok((
                                                HostRecord {
                                                    id: r.get(0)?,
                                                    name: r.get(1)?,
                                                    hostname: r.get(2)?,
                                                    port: r.get(3)?,
                                                    username: r.get(4)?,
                                                    auth_type: if auth_str == "private_key" {
                                                        crate::db::models::AuthType::PrivateKey
                                                    } else {
                                                        crate::db::models::AuthType::Password
                                                    },
                                                    encrypted_password: r.get(6)?,
                                                    encrypted_private_key: r.get(7)?,
                                                    encrypted_passphrase: r.get(8)?,
                                                    jump_host_id: r.get(9)?,
                                                    tags: serde_json::from_str(&tags_raw).unwrap_or_default(),
                                                    notes: r.get(11)?,
                                                    created_at: r.get(12)?,
                                                    updated_at: r.get(13)?,
                                                },
                                                r.get(14)?,
                                            ))
                                        },
                                    )
                                    .optional()?;
                                if let Some((h, Some(fp))) = hrec {
                                    list.push((h, fp));
                                }
                            }
                            Ok((list, true))
                        })
                        .await?
                } else {
                    (vec![], false)
                };
                let mut re_sealed = Vec::new();
                for (h, fp) in re_seal_hosts {
                    if let Ok(s) = unattended::seal_host_grant(&st, &id, &h, &fp).await {
                        re_sealed.push(PreparedHostSeal {
                            host_id: h.id,
                            sealed: s,
                        });
                    }
                }

                let (next_ver, prev_until) = st
                    .db
                    .with_conn(move |c| {
                        let tx = c.unchecked_transaction()?;
                        crate::api::control::verify_session(&tx, &auth)?;
                        let cur = load(&tx, &kid, true).map_err(|_| denied())?;
                        if cur.profile.has_profile {
                            verify_admin_workspace_manage(&tx, &owner, &cur.profile.workspace_id)?;
                        }
                        if cur.owner != owner || cur.access.disabled {
                            return Err(denied());
                        }
                        if ver.is_some_and(|v| v != cur.access.version) {
                            return Err(stale());
                        }
                        let mut a = cur.access.clone();
                        tx.execute("DELETE FROM client_previous WHERE key_id=?", [&kid])?;
                        if grace > 0 {
                            tx.execute(
                                "INSERT INTO client_previous(key_id,digest,hint,serial,valid_until) \
                                 SELECT id,digest,hint,?,min(expires,unixepoch()+?) FROM client_keys WHERE id=?",
                                params![a.serial, grace, kid],
                            )?;
                        }
                        a.serial += 1;
                        a.version += 1;
                        a.save(&tx, &kid)?;
                        if grace == 0 {
                            tx.execute(
                                "UPDATE client_keys SET generation=generation+1, digest=?, hint=?, last_used=NULL, turbo_until=NULL, turbo_epoch=NULL WHERE id=?",
                                params![digest, hint, kid],
                            )?;
                            for ph in re_sealed {
                                tx.execute(
                                    "INSERT INTO client_ssh_grants(key_id,host_id,generation,epoch,binding,sealed,locked,updated) \
                                     VALUES(?,?,?,?,?,?,0,unixepoch())",
                                    params![
                                        kid,
                                        ph.host_id,
                                        ph.sealed.generation,
                                        ph.sealed.epoch,
                                        ph.sealed.binding,
                                        ph.sealed.sealed,
                                    ],
                                )?;
                            }
                        } else {
                            tx.execute(
                                "UPDATE client_keys SET digest=?, hint=?, last_used=NULL WHERE id=?",
                                params![digest, hint, kid],
                            )?;
                        }
                        audit(
                            &tx,
                            &kid,
                            &owner,
                            if grace > 0 { "key.handover" } else { "key.rotate" },
                            None,
                            "ok",
                        )?;
                        let prev_until = tx
                            .query_row(
                                "SELECT valid_until FROM client_previous WHERE key_id=? AND valid_until>unixepoch()",
                                [&kid],
                                |r| r.get::<_, i64>(0),
                            )
                            .optional()?;
                        tx.commit()?;
                        Ok((a.version, prev_until))
                    })
                    .await?;
                if grace == 0 {
                    st.unattended.revoke(&id).await;
                }
                actions::notify();
                Ok(Json(json!({
                    "ok": true,
                    "id": id,
                    "token": token,
                    "version": next_ver,
                    "previous_until": prev_until,
                })))
            }
            "end_overlap" | "disable" | "enable" => {
                let act = req.action.clone();
                let ver = req.version;
                let kid = id.clone();
                let next_ver = st
                    .db
                    .with_conn(move |c| {
                        let tx = c.unchecked_transaction()?;
                        crate::api::control::verify_session(&tx, &auth)?;
                        let cur = load(&tx, &kid, true).map_err(|_| denied())?;
                        if cur.owner != owner {
                            return Err(denied());
                        }
                        if ver.is_some_and(|v| v != cur.access.version) {
                            return Err(stale());
                        }
                        let mut a = cur.access.clone();
                        tx.execute("DELETE FROM client_previous WHERE key_id=?", [&kid])?;
                        if act == "disable" {
                            // A later re-enable must not resurrect an admitted old request.
                            a.serial += 1;
                            a.disabled = true;
                        } else if act == "enable" {
                            if cur.profile.has_profile {
                                verify_admin_workspace_manage(&tx, &owner, &cur.profile.workspace_id)?;
                            }
                            a.disabled = false;
                        }
                        a.version += 1;
                        a.save(&tx, &kid)?;
                        if act == "disable" {
                            tx.execute(
                                "UPDATE client_keys SET turbo_until=NULL, turbo_epoch=NULL WHERE id=?",
                                [&kid],
                            )?;
                        }
                        audit(&tx, &kid, &owner, &format!("key.{act}"), None, "ok")?;
                        tx.commit()?;
                        Ok(a.version)
                    })
                    .await?;
                if req.action == "disable" {
                    st.unattended.revoke(&id).await;
                }
                actions::notify();
                Ok(Json(json!({"ok": true, "id": id, "version": next_ver})))
            }
            "revoke" => {
                let kid = id.clone();
                st.db
                    .with_conn(move |c| {
                        let tx = c.unchecked_transaction()?;
                        crate::api::control::verify_session(&tx, &auth)?;
                        if tx.execute(
                            "UPDATE client_keys SET revoked=unixepoch() WHERE owner=? AND id=? AND revoked IS NULL",
                            params![owner, kid],
                        )? != 1
                        {
                            return Err(stale());
                        }
                        audit(&tx, &kid, &owner, "key.revoke", None, "ok")?;
                        tx.commit()?;
                        Ok(())
                    })
                    .await?;
                st.unattended.revoke(&id).await;
                actions::notify();
                Ok(Json(json!({"ok": true, "revoked": true})))
            }
            "delete" => {
                let kid = id.clone();
                st.db
                    .with_conn(move |c| {
                        let tx = c.unchecked_transaction()?;
                        crate::api::control::verify_session(&tx, &auth)?;
                        if tx.execute(
                            "UPDATE client_keys SET revoked=coalesce(revoked,unixepoch()), name='[deleted]', \
                             hint='', digest='deleted:'||id, scopes='[]', direct=0, generation=generation+1 \
                             WHERE owner=?1 AND id=?2 AND digest<>'deleted:'||id \
                             AND NOT EXISTS(SELECT 1 FROM client_requests WHERE key_id=?2 AND status='running')",
                            params![owner, kid],
                        )? != 1
                        {
                            return Err(stale());
                        }
                        tx.execute("DELETE FROM client_targets WHERE key_id=?", [&kid])?;
                        tx.execute("DELETE FROM client_access WHERE key_id=?", [&kid])?;
                        tx.execute(
                            "DELETE FROM access_key_cloud_grants WHERE key_kind='client' AND key_id=?",
                            [&kid],
                        )?;
                        tx.execute(
                            "DELETE FROM access_key_github_grants WHERE key_kind='client' AND key_id=?",
                            [&kid],
                        )?;
                        tx.execute(
                            "DELETE FROM access_key_profiles WHERE key_kind='client' AND key_id=?",
                            [&kid],
                        )?;
                        tx.execute(
                            "UPDATE project_releases SET session_hash=NULL WHERE status='planned' AND session_hash=?",
                            [format!("client:{kid}")],
                        )?;
                        audit(&tx, &kid, &owner, "key.delete", None, "ok")?;
                        tx.commit()?;
                        Ok(())
                    })
                    .await?;
                st.unattended.revoke(&id).await;
                actions::notify();
                Ok(Json(json!({"ok": true, "deleted": true})))
            }
            _ => Err(bad("Unknown lifecycle action")),
        }
    } else if kind == "workspace" {
        let kid = id.clone();
        let act = req.action.clone();
        let ver = req.version;
        let grace = req.grace_seconds as i64;
        if act == "rotate" && !(0..=86400).contains(&grace) {
            return Err(bad("Grace period must be 0..=86400 seconds"));
        }
        let out = st
            .db
            .with_conn(move |c| {
                let tx = c.unchecked_transaction()?;
                crate::api::control::verify_session(&tx, &auth)?;
                let ws: String = tx
                    .query_row("SELECT ws FROM ws_keys WHERE id=?", [&kid], |r| r.get(0))
                    .optional()?
                    .ok_or_else(|| AppError::NotFound("Workspace key not found".into()))?;
                verify_admin_workspace_manage(&tx, &owner, &ws)?;
                if let Some(v) = ver {
                    let ok: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM ws_keys WHERE ws=? AND id=? AND version=?)",
                        params![ws, kid, v],
                        |r| r.get(0),
                    )?;
                    if !ok {
                        return Err(stale());
                    }
                }
                let mut res = json!({"ok": true, "id": kid});
                match act.as_str() {
                    "rotate" => {
                        let mut bytes = [0u8; 32];
                        rand::rng().fill_bytes(&mut bytes);
                        let raw = format!("ows_{}", URL_SAFE_NO_PAD.encode(bytes));
                        if tx.execute(
                            "UPDATE ws_keys SET previous=iif(?1>0,digest,NULL), overlap_until=min(expires,unixepoch()+?1), \
                             digest=?2, hint=?3, version=version+1 \
                             WHERE ws=?4 AND id=?5 AND disabled=0 AND revoked IS NULL AND expires>unixepoch()",
                            params![grace, hash_session_token(&raw), &raw[..10], ws, kid],
                        )? != 1
                        {
                            return Err(denied());
                        }
                        iam::bind_workspace_issuer(&tx, &ws, &kid, &owner)?;
                        crate::api::workspaces::append_audit(&tx, &owner, &ws, "key.rotate", &kid, "ok")?;
                        res["token"] = json!(raw);
                    }
                    "end_overlap" => {
                        tx.execute(
                            "UPDATE ws_keys SET previous=NULL, overlap_until=NULL, version=version+1 WHERE ws=? AND id=?",
                            params![ws, kid],
                        )?;
                    }
                    "disable" | "enable" | "revoke" => {
                        if tx.execute(
                            "UPDATE ws_keys SET disabled=?, revoked=iif(?,unixepoch(),NULL), previous=NULL, overlap_until=NULL, version=version+1 \
                             WHERE ws=? AND id=? AND revoked IS NULL",
                            params![act != "enable", act == "revoke", ws, kid],
                        )? != 1
                        {
                            return Err(denied());
                        }
                    }
                    "delete" => {
                        if tx.execute(
                            "UPDATE ws_keys SET revoked=coalesce(revoked,unixepoch()), disabled=1, previous=NULL, overlap_until=NULL, version=version+1 \
                             WHERE ws=?1 AND id=?2 AND NOT EXISTS(SELECT 1 FROM ws_plans WHERE ws=?1 AND actor='machine:'||?2 AND status='running')",
                            params![ws, kid],
                        )? != 1 { return Err(stale()); }
                        if tx.execute("DELETE FROM ws_keys WHERE ws=? AND id=?", params![ws, kid])?
                            != 1
                        {
                            return Err(stale());
                        }
                        res["deleted"] = json!(true);
                    }
                    _ => return Err(bad("Unknown lifecycle action")),
                }
                audit(&tx, &kid, &owner, &format!("workspace_key.{act}"), None, "ok")?;
                tx.commit()?;
                Ok(res)
            })
            .await?;
        Ok(Json(out))
    } else {
        Err(bad("Key kind must be 'client' or 'workspace'"))
    }
}

#[derive(Deserialize)]
struct ProbeFingerprintsReq {
    host_ids: Vec<String>,
    #[serde(default = "default_true")]
    live: bool,
}

async fn probe_fingerprints(
    State(st): State<AppState>,
    _auth: UnlockedAuth,
    Json(req): Json<ProbeFingerprintsReq>,
) -> AppResult<Json<Value>> {
    if req.host_ids.is_empty() || req.host_ids.len() > 50 {
        return Err(bad("Select 1 to 50 hosts to probe"));
    }
    let ids = req.host_ids.clone();
    let targets = st
        .db
        .with_conn(move |c| {
            let mut out = Vec::new();
            for hid in ids {
                let row: Option<(String, String, u16, Option<String>, Option<String>, Option<String>)> = c
                    .query_row(
                        "SELECT h.name, h.hostname, h.port, h.jump_host_id, k.algorithm, k.fingerprint \
                         FROM hosts h LEFT JOIN known_hosts k ON k.hostname=h.hostname AND k.port=h.port \
                         WHERE h.id=?",
                        [&hid],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                    )
                    .optional()?;
                if let Some((name, hostname, port, jump, known_algo, known_fp)) = row {
                    out.push((hid, name, hostname, port, jump, known_algo, known_fp));
                }
            }
            Ok(out)
        })
        .await?;

    let mut results = Vec::new();
    for (host_id, name, hostname, port, jump, known_algo, known_fp) in targets {
        if jump.is_some() {
            results.push(json!({
                "host_id": host_id,
                "name": name,
                "hostname": hostname,
                "port": port,
                "status": "jump_host",
                "known_algorithm": known_algo,
                "known_fingerprint": known_fp,
                "presented_algorithm": null,
                "presented_fingerprint": null,
                "error": "Jump hosts cannot be probed directly for unattended SSH",
            }));
            continue;
        }
        if !req.live && known_fp.is_some() {
            results.push(json!({
                "host_id": host_id,
                "name": name,
                "hostname": hostname,
                "port": port,
                "status": "verified",
                "known_algorithm": known_algo,
                "known_fingerprint": known_fp,
                "presented_algorithm": known_algo,
                "presented_fingerprint": known_fp,
                "error": null,
            }));
            continue;
        }
        match crate::ssh::client::probe_host_key(&hostname, port).await {
            Ok((algo, fp)) => {
                let status = match known_fp.as_deref() {
                    None => "unverified",
                    Some(kfp) if kfp == fp => "verified",
                    Some(_) => "changed",
                };
                results.push(json!({
                    "host_id": host_id,
                    "name": name,
                    "hostname": hostname,
                    "port": port,
                    "status": status,
                    "known_algorithm": known_algo,
                    "known_fingerprint": known_fp,
                    "presented_algorithm": algo,
                    "presented_fingerprint": fp,
                    "error": null,
                }));
            }
            Err(e) => {
                results.push(json!({
                    "host_id": host_id,
                    "name": name,
                    "hostname": hostname,
                    "port": port,
                    "status": "unreachable",
                    "known_algorithm": known_algo,
                    "known_fingerprint": known_fp,
                    "presented_algorithm": null,
                    "presented_fingerprint": null,
                    "error": e.to_string(),
                }));
            }
        }
    }
    Ok(Json(json!({"hosts": results})))
}

#[derive(Deserialize)]
struct ConfirmFingerprintsReq {
    items: Vec<ConfirmFingerprintItem>,
}

async fn confirm_fingerprints(
    State(st): State<AppState>,
    _auth: UnlockedAuth,
    Json(req): Json<ConfirmFingerprintsReq>,
) -> AppResult<Json<Value>> {
    if req.items.is_empty() || req.items.len() > 50 {
        return Err(bad("Provide 1 to 50 host fingerprints to confirm"));
    }
    for item in &req.items {
        if item.host_id.is_empty()
            || item.algorithm.trim().is_empty()
            || !item.fingerprint.starts_with("SHA256:")
            || item.fingerprint.len() < 16
        {
            return Err(bad("Invalid SSH SHA256 fingerprint or algorithm"));
        }
    }
    let items = req.items;
    let updated = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            let now_rfc = chrono::Utc::now().to_rfc3339();
            let mut count = 0usize;
            for item in items {
                let (hostname, port): (String, u16) = tx
                    .query_row(
                        "SELECT hostname, port FROM hosts WHERE id=?",
                        [&item.host_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?
                    .ok_or_else(|| AppError::NotFound(format!("Host '{}' not found", item.host_id)))?;
                tx.execute(
                    "INSERT INTO known_hosts(hostname, port, algorithm, fingerprint, first_seen_at, last_seen_at) \
                     VALUES(?,?,?,?,?,?) \
                     ON CONFLICT(hostname, port) DO UPDATE SET algorithm=excluded.algorithm, fingerprint=excluded.fingerprint, last_seen_at=excluded.last_seen_at",
                    params![
                        hostname,
                        port,
                        item.algorithm.trim(),
                        item.fingerprint.trim(),
                        now_rfc,
                        now_rfc
                    ],
                )?;
                count += 1;
            }
            tx.commit()?;
            Ok(count)
        })
        .await?;
    Ok(Json(json!({"ok": true, "confirmed": updated})))
}

#[derive(Deserialize)]
struct DryRunDraft {
    #[serde(default = "default_personal")]
    workspace_id: String,
    #[serde(default = "default_manual")]
    run_mode: String,
    #[serde(default = "default_true")]
    direct: bool,
    #[serde(default)]
    host_ids: Vec<String>,
    #[serde(default)]
    host_tags: Vec<String>,
    #[serde(default = "default_custom")]
    host_preset: String,
    #[serde(default)]
    host_roles: BTreeMap<String, HostRoleConfig>,
    #[serde(default)]
    actions: access::Actions,
    #[serde(default)]
    cloud_grants: Vec<CloudGrantInput>,
    #[serde(default)]
    github_grants: Vec<GithubGrantInput>,
    #[serde(default)]
    guardrails: Guardrails,
}

#[derive(Deserialize)]
struct DryRunRequest {
    key_kind: Option<String>,
    key_id: Option<String>,
    draft: Option<DryRunDraft>,
    #[serde(default)]
    simulate_vault_locked: bool,
    tool: String,
    host_id: Option<String>,
    account_id: Option<String>,
    #[serde(default)]
    arguments: Value,
}

async fn dry_run(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<DryRunRequest>,
) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username.clone();
    let (_, unattended_ready, unattended_reason) = unattended::check_readiness(&st).await;
    let out = st
        .db
        .with_conn(move |c| {
            evaluate_dry_run(c, &owner, &req, unattended_ready, unattended_reason.as_deref())
        })
        .await?;
    Ok(Json(out))
}

fn evaluate_dry_run(
    c: &Connection,
    owner: &str,
    req: &DryRunRequest,
    unattended_ready: bool,
    unattended_reason: Option<&str>,
) -> AppResult<Value> {
    let mut checks: Vec<Value> = Vec::new();
    let push_check = |checks: &mut Vec<Value>, step: &str, ok: bool, detail: String| {
        checks.push(json!({"step": step, "ok": ok, "detail": detail}));
    };

    // Build effective simulation state from draft OR persisted key
    struct SimState {
        key_kind: String,
        key_id: String,
        workspace_id: String,
        run_mode: String,
        direct: bool,
        scopes: Vec<String>,
        hosts: Vec<String>,
        visible_hosts: Vec<String>,
        tools: Vec<String>,
        actions: access::Actions,
        host_roles: BTreeMap<String, HostRoleConfig>,
        cloud_scope_mode: String,
        cloud_grants: HashMap<String, (bool, bool, String, bool)>, // account_id -> (read, write, delete, sealed_or_planned)
        github_grants: HashMap<String, (bool, bool, String, Vec<String>, bool)>, // account_id -> (read, write, delete, repo_allowlist, sealed_or_planned)
        guardrails: Guardrails,
        is_draft: bool,
        has_profile: bool,
    }

    let sim = if let Some(d) = &req.draft {
        verify_admin_workspace_manage(c, owner, &d.workspace_id)?;
        let mut cloud_tuples = Vec::new();
        let mut cg_map = HashMap::new();
        for cg in &d.cloud_grants {
            let (_, r, w, del) = cg.normalized()?;
            cloud_tuples.push((cg.account_id.clone(), r, w, del.clone()));
            cg_map.insert(
                cg.account_id.clone(),
                (r, w, del, d.run_mode == "unattended" && unattended_ready),
            );
        }
        let mut github_tuples = Vec::new();
        let mut gg_map = HashMap::new();
        for gg in &d.github_grants {
            let (_, r, w, del, repos) = gg.normalized()?;
            github_tuples.push((gg.account_id.clone(), r, w, del.clone()));
            gg_map.insert(
                gg.account_id.clone(),
                (r, w, del, repos, d.run_mode == "unattended" && unattended_ready),
            );
        }
        let (scopes, tools, host_roles) = if d.host_ids.is_empty()
            && d.host_tags.is_empty()
            && cloud_tuples.is_empty()
            && github_tuples.is_empty()
        {
            (vec![], vec![], BTreeMap::new())
        } else {
            derive_scopes_and_tools(
                &d.host_ids,
                &d.host_tags,
                &d.host_preset,
                &d.host_roles,
                &cloud_tuples,
                &github_tuples,
            )?
        };
        let access_tmp = Access {
            host_tags: d.host_tags.clone(),
            tools: tools.clone(),
            actions: d.actions.clone(),
            ..Access::default()
        };
        let visible_hosts = access_tmp.visible_hosts(c, &d.host_ids)?;
        push_check(&mut checks, "key_status", true, "基于当前草稿配置模拟".into());
        SimState {
            key_kind: req.key_kind.clone().unwrap_or_else(|| "client".into()),
            key_id: req.key_id.clone().unwrap_or_default(),
            workspace_id: d.workspace_id.clone(),
            run_mode: d.run_mode.clone(),
            direct: d.direct,
            scopes,
            hosts: d.host_ids.clone(),
            visible_hosts,
            tools,
            actions: d.actions.clone(),
            host_roles,
            cloud_scope_mode: "explicit".into(),
            cloud_grants: cg_map,
            github_grants: gg_map,
            guardrails: d.guardrails.clone(),
            is_draft: true,
            has_profile: true,
        }
    } else {
        let kind = req.key_kind.as_deref().unwrap_or("client");
        let kid = req
            .key_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| bad("Provide either draft or key_id"))?;
        if kind == "workspace" {
            let (ws, perms_raw, hosts_raw, disabled, revoked, expires): (
                String,
                String,
                String,
                bool,
                Option<i64>,
                i64,
            ) = c
                .query_row(
                    "SELECT ws, permissions, host_ids, disabled, revoked, expires FROM ws_keys WHERE id=?",
                    [kid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .optional()?
                .ok_or_else(|| AppError::NotFound("Workspace key not found".into()))?;
            verify_admin_workspace_manage(c, owner, &ws)?;
            let now_ts = chrono::Utc::now().timestamp();
            if revoked.is_some() || disabled || expires <= now_ts {
                push_check(&mut checks, "key_status", false, "密钥已停用、撤销或过期".into());
                return Ok(json!({
                    "decision": "deny",
                    "reason_code": "UNAUTHORIZED",
                    "reason": "密钥处于非活动状态（已停用、已撤销或已过期）",
                    "missing_scope": null,
                    "guardrail": null,
                    "vault_locked_simulated": req.simulate_vault_locked,
                    "run_mode": "manual",
                    "effective_mode": "denied",
                    "checks": checks,
                }));
            }
            push_check(&mut checks, "key_status", true, "工作空间密钥有效".into());
            let ws_perms: Vec<String> = serde_json::from_str(&perms_raw).unwrap_or_default();
            let mut scopes = Vec::new();
            if ws_perms.iter().any(|p| p == "cloud.read") {
                scopes.push("cloud.read".into());
            }
            if ws_perms.iter().any(|p| p == "cloud.write") {
                scopes.push("cloud.write".into());
            }
            if ws_perms.iter().any(|p| p == "github.read") {
                scopes.push("github.read".into());
            }
            if ws_perms.iter().any(|p| p == "github.write") {
                scopes.push("github.write".into());
            }
            let profile = load_profile(c, "workspace", kid)?;
            let mut cg_map = HashMap::new();
            let mut stmt = c.prepare(
                "SELECT account_id, allow_read, allow_write, allow_delete, sealed IS NOT NULL \
                 FROM access_key_cloud_grants WHERE key_kind='workspace' AND key_id=?",
            )?;
            for r in stmt.query_map([kid], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, bool>(1)?,
                    r.get::<_, bool>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, bool>(4)?,
                ))
            })? {
                let (aid, ar, aw, ad, has_s) = r?;
                cg_map.insert(aid, (ar, aw, ad, has_s && unattended_ready));
            }
            let mut gg_map = HashMap::new();
            let mut gstmt = c.prepare(
                "SELECT account_id, allow_read, allow_write, allow_delete, repo_allowlist_json, sealed IS NOT NULL \
                 FROM access_key_github_grants WHERE key_kind='workspace' AND key_id=?",
            )?;
            for r in gstmt.query_map([kid], |r| {
                let repos_raw: String = r.get(4)?;
                let repos: Vec<String> = serde_json::from_str(&repos_raw).unwrap_or_default();
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? != 0,
                    r.get::<_, i64>(2)? != 0,
                    r.get::<_, String>(3)?,
                    repos,
                    r.get::<_, bool>(5)?,
                ))
            })? {
                let (aid, ar, aw, ad, repos, has_s) = r?;
                gg_map.insert(aid, (ar, aw, ad, repos, has_s && unattended_ready));
            }
            let hosts: Vec<String> = serde_json::from_str(&hosts_raw).unwrap_or_default();
            SimState {
                key_kind: "workspace".into(),
                key_id: kid.into(),
                workspace_id: ws,
                run_mode: profile.run_mode,
                direct: true,
                scopes,
                hosts: hosts.clone(),
                visible_hosts: hosts,
                tools: vec![],
                actions: BTreeMap::new(),
                host_roles: BTreeMap::new(),
                cloud_scope_mode: profile.cloud_scope_mode,
                cloud_grants: cg_map,
                github_grants: gg_map,
                guardrails: profile.guardrails,
                is_draft: false,
                has_profile: profile.has_profile,
            }
        } else {
            let mut k = match load(c, kid, true) {
                Ok(k) if k.owner == owner => k,
                _ => {
                    push_check(&mut checks, "key_status", false, "密钥不存在、已撤销或已过期".into());
                    return Ok(json!({
                        "decision": "deny",
                        "reason_code": "UNAUTHORIZED",
                        "reason": "密钥不存在、已撤销或已过期",
                        "missing_scope": null,
                        "guardrail": null,
                        "vault_locked_simulated": req.simulate_vault_locked,
                        "run_mode": "manual",
                        "effective_mode": "denied",
                        "checks": checks,
                    }));
                }
            };
            if k.access.disabled {
                push_check(&mut checks, "key_status", false, "密钥已停用".into());
                return Ok(json!({
                    "decision": "deny",
                    "reason_code": "UNAUTHORIZED",
                    "reason": "密钥已被停用",
                    "missing_scope": null,
                    "guardrail": null,
                    "vault_locked_simulated": req.simulate_vault_locked,
                    "run_mode": k.profile.run_mode,
                    "effective_mode": "denied",
                    "checks": checks,
                }));
            }
            push_check(&mut checks, "key_status", true, "客户端密钥处于有效状态".into());
            let mut cg_map = HashMap::new();
            let mut stmt = c.prepare(
                "SELECT account_id, allow_read, allow_write, allow_delete, sealed IS NOT NULL \
                 FROM access_key_cloud_grants WHERE key_kind='client' AND key_id=?",
            )?;
            for r in stmt.query_map([kid], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, bool>(1)?,
                    r.get::<_, bool>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, bool>(4)?,
                ))
            })? {
                let (aid, ar, aw, ad, has_s) = r?;
                cg_map.insert(aid, (ar, aw, ad, has_s && unattended_ready));
            }
            let mut gg_map = HashMap::new();
            let mut gstmt = c.prepare(
                "SELECT account_id, allow_read, allow_write, allow_delete, repo_allowlist_json, sealed IS NOT NULL \
                 FROM access_key_github_grants WHERE key_kind='client' AND key_id=?",
            )?;
            for r in gstmt.query_map([kid], |r| {
                let repos_raw: String = r.get(4)?;
                let repos: Vec<String> = serde_json::from_str(&repos_raw).unwrap_or_default();
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? != 0,
                    r.get::<_, i64>(2)? != 0,
                    r.get::<_, String>(3)?,
                    repos,
                    r.get::<_, bool>(5)?,
                ))
            })? {
                let (aid, ar, aw, ad, repos, has_s) = r?;
                gg_map.insert(aid, (ar, aw, ad, repos, has_s && unattended_ready));
            }
            k.visible_hosts = k.access.visible_hosts(c, &k.hosts)?;
            iam::check_client(c, &mut k)?;
            let visible_hosts = k.visible_hosts;
            SimState {
                key_kind: "client".into(),
                key_id: kid.into(),
                workspace_id: k.profile.workspace_id,
                run_mode: k.profile.run_mode,
                direct: k.direct,
                scopes: k.scopes,
                hosts: k.hosts,
                visible_hosts,
                tools: k.access.tools,
                actions: k.access.actions,
                host_roles: k.profile.host_roles,
                cloud_scope_mode: k.profile.cloud_scope_mode,
                cloud_grants: cg_map,
                github_grants: gg_map,
                guardrails: k.profile.guardrails,
                is_draft: false,
                has_profile: k.profile.has_profile,
            }
        }
    };

    let deny_reply = |code: &str, reason: String, missing_scope: Option<&str>, guardrail: Option<&str>, checks: Vec<Value>| {
        json!({
            "decision": "deny",
            "reason_code": code,
            "reason": reason,
            "missing_scope": missing_scope,
            "guardrail": guardrail,
            "vault_locked_simulated": req.simulate_vault_locked,
            "run_mode": sim.run_mode,
            "effective_mode": "denied",
            "checks": checks,
        })
    };

    // Check 1: Tool existence & key-level scope
    let tool = req.tool.trim();
    if catalog::known_tool(tool) == "unknown" {
        push_check(&mut checks, "tool_scope", false, format!("未知工具: {tool}"));
        return Ok(deny_reply("NOT_FOUND", format!("未知工具: {tool}"), None, None, checks));
    }
    let sim_key = Key {
        tool_snapshot: if sim.is_draft {None} else {Some(iam::snapshot(c,&sim.key_kind,&sim.key_id)?)},
        id: sim.key_id.clone(),
        workspace_proof: (sim.key_kind == "workspace").then(|| "sim".into()),
        scopes: sim.scopes.clone(),
        hosts: sim.hosts.clone(),
        visible_hosts: sim.visible_hosts.clone(),
        direct: sim.direct,
        access: Access {
            tools: sim.tools.clone(),
            actions: sim.actions.clone(),
            ..Access::default()
        },
        profile: KeyProfile {
            has_profile: sim.has_profile,
            workspace_id: sim.workspace_id.clone(),
            run_mode: sim.run_mode.clone(),
            host_roles: sim.host_roles.clone(),
            cloud_scope_mode: sim.cloud_scope_mode.clone(),
            guardrails: sim.guardrails.clone(),
            ..KeyProfile::default()
        },
        ..Key::default()
    };
    if !catalog::allowed(&sim_key, tool) {
        let missing = catalog::required_scope_for_tool(tool);
        let msg = if missing.is_empty() {
            format!("工具 '{tool}' 不在此密钥允许的工具范围内")
        } else {
            format!("缺少权限 scope '{missing}'，无法调用工具 '{tool}'")
        };
        push_check(&mut checks, "tool_scope", false, msg.clone());
        return Ok(deny_reply(
            "CLIENT_SCOPE",
            msg,
            (!missing.is_empty()).then_some(missing),
            None,
            checks,
        ));
    }
    push_check(&mut checks, "tool_scope", true, format!("工具 '{tool}' 在密钥授权范围内"));

    // Branch A: Cloud tools
    if matches!(tool, "cloud_accounts_list" | "cloud_api_call") {
        if tool == "cloud_accounts_list" {
            push_check(&mut checks, "target_isolation", true, format!("列出工作空间 '{}' 内已授权的云账户", sim.workspace_id));
            return Ok(json!({
                "decision": "allow",
                "reason_code": "OK",
                "reason": "允许读取已授权云账户列表（不涉及密文解密，锁库状态亦可读）",
                "missing_scope": null,
                "guardrail": null,
                "vault_locked_simulated": req.simulate_vault_locked,
                "run_mode": sim.run_mode,
                "effective_mode": "direct",
                "checks": checks,
            }));
        }
        let aid = req
            .account_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| req.arguments.get("account_id").and_then(Value::as_str))
            .ok_or_else(|| bad("Dry-run for cloud_api_call requires account_id"))?;

        let acct = match load_account_for_sealing(c, &sim.workspace_id, aid) {
            Ok(a) => a,
            Err(e) => {
                push_check(&mut checks, "target_isolation", false, e.to_string());
                return Ok(deny_reply(e.code(), e.to_string(), None, None, checks));
            }
        };

        if sim.workspace_id=="personal" && acct.owner_ws=="personal" && !cloud_owner(c,aid,owner)? {
            return Ok(deny_reply("CLIENT_SCOPE", "无权访问此云账户".into(), None, None, checks));
        }
        let grant = if sim.cloud_scope_mode == "explicit" {
            match sim.cloud_grants.get(aid) {
                Some(g) => Some(g.clone()),
                None => {
                    let msg = format!("云账户 '{}' ({aid}) 未勾选授权给此密钥", acct.name);
                    push_check(&mut checks, "target_isolation", false, msg.clone());
                    return Ok(deny_reply("CLIENT_SCOPE", msg, Some("cloud.read"), None, checks));
                }
            }
        } else {
            None
        };
        push_check(
            &mut checks,
            "target_isolation",
            true,
            format!("云账户 '{}' 属于或已共享至工作空间 '{}'", acct.name, sim.workspace_id),
        );

        // Classify read / write / high-risk delete
        let method = req
            .arguments
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let rpc_action = req
            .arguments
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("");
        let is_high_risk = method == "DELETE"
            || ["Delete", "Terminate", "Release"]
                .iter()
                .any(|p| rpc_action.starts_with(p))
            || ["delete", "terminate", "release", "cancel"]
                .iter()
                .any(|p| rpc_action.to_ascii_lowercase().starts_with(p));
        let is_write = is_high_risk
            || matches!(method.as_str(), "POST" | "PUT" | "PATCH")
            || (!rpc_action.is_empty()
                && !["Describe", "List", "Get", "Query", "Check", "info", "list", "get"]
                    .iter()
                    .any(|p| rpc_action.starts_with(p)));

        let can_read = sim_key.allows("cloud.read") && grant.as_ref().is_none_or(|g| g.0);
        let can_write = sim_key.allows("cloud.write") && grant.as_ref().is_none_or(|g| g.1)
            && acct.shared_allow_write.unwrap_or(true);
        if is_write && !can_write {
            let msg = if acct.shared_allow_write == Some(false) {
                format!("跨空间共享云账户 '{}' 为只读共享，禁止写入", acct.name)
            } else {
                format!("此密钥对云账户 '{}' 缺少写入权限 (cloud.write)", acct.name)
            };
            push_check(&mut checks, "cloud_permission", false, msg.clone());
            return Ok(deny_reply("CLIENT_SCOPE", msg, Some("cloud.write"), None, checks));
        }
        if !is_write && !can_read {
            let msg = format!("此密钥对云账户 '{}' 缺少读取权限 (cloud.read)", acct.name);
            push_check(&mut checks, "cloud_permission", false, msg.clone());
            return Ok(deny_reply("CLIENT_SCOPE", msg, Some("cloud.read"), None, checks));
        }
        push_check(
            &mut checks,
            "cloud_permission",
            true,
            if is_write {
                "允许对此云账户执行写入调用".into()
            } else {
                "允许对此云账户执行只读调用".into()
            },
        );

        // Check locked-vault & unattended readiness
        if req.simulate_vault_locked {
            if sim.run_mode == "manual" {
                let msg = "保险库已锁定，且当前密钥运行模式为「仅手动解锁」，拒绝后台解密云凭据".into();
                push_check(&mut checks, "vault_and_unattended", false, msg);
                return Ok(deny_reply(
                    "VAULT_LOCKED",
                    "保险库已锁定，且密钥处于「仅手动解锁」模式".into(),
                    None,
                    None,
                    checks,
                ));
            }
            if !unattended_ready {
                let msg = unattended_reason
                    .unwrap_or("服务端 [unattended] key_file 未就绪")
                    .to_owned();
                push_check(&mut checks, "vault_and_unattended", false, msg.clone());
                return Ok(deny_reply("UNATTENDED_NOT_READY", msg, None, None, checks));
            }
            let has_grant = grant.as_ref().map_or_else(
                || {
                    c.query_row(
                        "SELECT delegated IS NOT NULL FROM ws_cloud_accounts WHERE ws=? AND id=?",
                        params![acct.owner_ws, acct.account_id],
                        |r| r.get::<_, bool>(0),
                    )
                    .unwrap_or(false)
                },
                |g| g.3,
            );
            if !has_grant {
                let msg = "云账户尚未签发独立后台托付副本（保存后台独立模式后自动签发）".into();
                push_check(&mut checks, "vault_and_unattended", false, msg);
                return Ok(deny_reply(
                    "VAULT_LOCKED",
                    "云账户尚未签发独立解密托付，锁库状态下无法调用".into(),
                    None,
                    None,
                    checks,
                ));
            }
            push_check(
                &mut checks,
                "vault_and_unattended",
                true,
                "后台独立运行模式已就绪，锁库状态下可独立解密调用".into(),
            );
        } else {
            push_check(&mut checks, "vault_and_unattended", true, "保险库已解锁，可直接解密调用".into());
        }

        // Check delete guardrail
        if is_high_risk {
            let acct_del = grant.as_ref().map(|g| g.2.as_str()).unwrap_or("approval");
            let g_del = sim.guardrails.delete_cloud.as_str();
            let eff = if acct_del == "deny" || g_del == "deny" {
                "deny"
            } else if acct_del == "approval" || g_del == "approval" {
                "approval"
            } else {
                "allow"
            };
            match eff {
                "deny" => {
                    let msg = "命中高危安全护栏 delete_cloud = 禁止，直接拦截云删除操作".into();
                    push_check(&mut checks, "guardrail", false, msg);
                    return Ok(deny_reply(
                        "GUARDRAIL_DENIED",
                        "高危云资源删除操作已被安全护栏或账户策略禁止".into(),
                        None,
                        Some("delete_cloud"),
                        checks,
                    ));
                }
                "approval" => {
                    push_check(
                        &mut checks,
                        "guardrail",
                        true,
                        "命中高危策略 delete_cloud = 面板审批，需管理员确认后执行".into(),
                    );
                    return Ok(json!({
                        "decision": "approval",
                        "reason_code": "APPROVAL_REQUIRED",
                        "reason": "高危云资源删除操作需在 OpsLink 面板审批后执行",
                        "missing_scope": null,
                        "guardrail": "delete_cloud",
                        "vault_locked_simulated": req.simulate_vault_locked,
                        "run_mode": sim.run_mode,
                        "effective_mode": "approval",
                        "checks": checks,
                    }));
                }
                _ => {
                    push_check(&mut checks, "guardrail", true, "高危策略 delete_cloud = 直接放行".into());
                }
            }
        }
        return Ok(json!({
            "decision": "allow",
            "reason_code": "OK",
            "reason": "所有检查通过，可直接放行执行",
            "missing_scope": null,
            "guardrail": null,
            "vault_locked_simulated": req.simulate_vault_locked,
            "run_mode": sim.run_mode,
            "effective_mode": "direct",
            "checks": checks,
        }));
    }

    // Branch G: GitHub tools
    if matches!(
        tool,
        "github_accounts_list" | "github_repos_list" | "github_repo_get" | "github_api_call" | "github_operation" | "github_capabilities"
    ) {
        if tool == "github_accounts_list" {
            push_check(
                &mut checks,
                "target_isolation",
                true,
                format!("列出此密钥已授权的 {} 个 GitHub 仓库账户（不含 SSO 登录链接）", sim.github_grants.len()),
            );
            return Ok(json!({
                "decision": "allow",
                "reason_code": "OK",
                "reason": "允许读取已授权 GitHub 账户元数据（不解密上游凭据，锁库状态亦可读）",
                "missing_scope": null,
                "guardrail": null,
                "vault_locked_simulated": req.simulate_vault_locked,
                "run_mode": sim.run_mode,
                "effective_mode": "direct",
                "checks": checks,
            }));
        }
        let target_aid = req
            .account_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| req.arguments.get("account_id").and_then(Value::as_str).filter(|s| !s.is_empty()))
            .map(str::to_owned)
            .or_else(|| {
                if sim.github_grants.len() == 1 {
                    sim.github_grants.keys().next().cloned()
                } else {
                    None
                }
            });
        let Some(aid) = target_aid else {
            let msg = if sim.github_grants.is_empty() {
                "此密钥尚未勾选任何 GitHub 账户".to_owned()
            } else {
                "已授权多个 GitHub 账户，请选择目标 account_id".to_owned()
            };
            push_check(&mut checks, "target_isolation", false, msg.clone());
            return Ok(deny_reply("CLIENT_SCOPE", msg, Some("github.read"), None, checks));
        };
        let Some((allow_read, allow_write, allow_delete, repos, has_sealed)) =
            sim.github_grants.get(&aid)
        else {
            let msg = format!("GitHub 账户 '{aid}' 未勾选授权给此密钥");
            push_check(&mut checks, "target_isolation", false, msg.clone());
            return Ok(deny_reply("CLIENT_SCOPE", msg, Some("github.read"), None, checks));
        };
        push_check(
            &mut checks,
            "target_isolation",
            true,
            format!("GitHub 账户 '{aid}' 已在账户级授权范围内"),
        );

        let method = if tool=="github_operation" {
            github::operations::preview_method(req.arguments["operation"].as_str().unwrap_or_default())?.to_owned()
        } else if tool == "github_api_call" {
            req.arguments
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .to_ascii_uppercase()
        } else {
            "GET".into()
        };
        let write = !matches!(method.as_str(), "GET" | "HEAD");
        let binding = if sim.is_draft {
            require_github_binding(c,&sim.workspace_id,&aid,write,method=="DELETE")
        } else {
            require_key_github_binding(c,&sim.key_kind,&sim.key_id,&aid,write,method=="DELETE")
        };
        if binding.is_err() || (sim.workspace_id=="personal" && require_github_owner(c,&aid,owner).is_err())
            || github::operations::preview_target(c, tool, &aid, &method, &req.arguments, repos).is_err() {
            let msg = "GitHub 目标不在授权范围内、账户不可用或请求参数无效".to_owned();
            push_check(&mut checks, "github_target", false, msg.clone());
            return Ok(deny_reply("GITHUB_POLICY", msg, None, None, checks));
        }
        let is_write = write;
        let is_delete = method == "DELETE";
        if is_write && (!sim_key.allows("github.write") || !*allow_write) {
            let msg = format!("此密钥或账户 '{aid}' 缺少写入权限 (github.write)，拒绝 {method} 请求");
            push_check(&mut checks, "github_permission", false, msg.clone());
            return Ok(deny_reply("CLIENT_SCOPE", msg, Some("github.write"), None, checks));
        }
        if !is_write && (!sim_key.allows("github.read") || !*allow_read) {
            let msg = format!("此密钥或账户 '{aid}' 缺少读取权限 (github.read)");
            push_check(&mut checks, "github_permission", false, msg.clone());
            return Ok(deny_reply("CLIENT_SCOPE", msg, Some("github.read"), None, checks));
        }
        push_check(
            &mut checks,
            "github_permission",
            true,
            if is_write {
                format!("允许对该 GitHub 账户执行 {method} 写入调用")
            } else {
                "允许对该 GitHub 账户执行只读查询".into()
            },
        );

        if is_delete {
            match allow_delete.as_str() {
                "deny" => {
                    let msg = "GitHub 账户删除策略为「禁止」，拦截 DELETE 操作".into();
                    push_check(&mut checks, "guardrail", false, msg);
                    return Ok(deny_reply(
                        "GUARDRAIL_DENIED",
                        "GitHub DELETE 操作被账户删除护栏拦截".into(),
                        None,
                        Some("delete_github"),
                        checks,
                    ));
                }
                "approval" => {
                    push_check(&mut checks, "guardrail", true, "高危 GitHub DELETE 需要显式放行策略".into());
                    return Ok(json!({
                        "decision": "approval",
                        "reason_code": "APPROVAL_REQUIRED",
                        "reason": "高危 GitHub 删除操作受账户删除护栏保护",
                        "missing_scope": null,
                        "guardrail": "delete_github",
                        "vault_locked_simulated": req.simulate_vault_locked,
                        "run_mode": sim.run_mode,
                        "effective_mode": "approval",
                        "checks": checks,
                    }));
                }
                _ => {}
            }
        }

        if req.simulate_vault_locked {
            if sim.run_mode == "manual" {
                let msg = "凭据库已锁定，且当前密钥为「仅手动解锁」模式，拒绝后台解密 GitHub 凭据".into();
                push_check(&mut checks, "vault_and_unattended", false, msg);
                return Ok(deny_reply(
                    "VAULT_LOCKED",
                    "凭据库已锁定，且密钥处于「仅手动解锁」模式".into(),
                    None,
                    None,
                    checks,
                ));
            }
            if !unattended_ready {
                let msg = unattended_reason
                    .unwrap_or("服务端 [unattended] key_file 未就绪")
                    .to_owned();
                push_check(&mut checks, "vault_and_unattended", false, msg.clone());
                return Ok(deny_reply("UNATTENDED_NOT_READY", msg, None, None, checks));
            }
            if !*has_sealed {
                let msg = "该 GitHub 账户尚未签发独立后台托付副本（保存后台独立运行模式后自动签发）".into();
                push_check(&mut checks, "vault_and_unattended", false, msg);
                return Ok(deny_reply(
                    "VAULT_LOCKED",
                    "GitHub 账户尚未签发独立托付副本，锁库状态下无法调用".into(),
                    None,
                    None,
                    checks,
                ));
            }
            push_check(
                &mut checks,
                "vault_and_unattended",
                true,
                "后台独立运行托付已就绪，锁库与重启后可独立访问 GitHub API".into(),
            );
        } else {
            push_check(&mut checks, "vault_and_unattended", true, "凭据库已解锁，可直接调用 GitHub API".into());
        }

        if is_write && (tool=="github_operation" || method!="POST" || !req.arguments["path"].as_str().is_some_and(|p|p.ends_with("/issues"))) {
            return Ok(json!({"decision":"approval","reason_code":"APPROVAL_REQUIRED","reason":"实际提交须通过仓库策略、上游权限检查和人工审批","checks":checks,"effective_mode":"approval","run_mode":sim.run_mode,"vault_locked_simulated":req.simulate_vault_locked}));
        }
        return Ok(json!({
            "decision": "allow",
            "reason_code": "OK",
            "reason": "本地权限检查通过，执行时还将核查仓库策略和 GitHub 权限",
            "missing_scope": null,
            "guardrail": null,
            "vault_locked_simulated": req.simulate_vault_locked,
            "run_mode": sim.run_mode,
            "effective_mode": "direct",
            "checks": checks,
        }));
    }

    // Branch B: Host tools
    let hid = req
        .host_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| req.arguments.get("host_id").and_then(Value::as_str));

    if let Some(hid) = hid {
        if let Err(e) = verify_host_in_workspace(c, &sim.workspace_id, hid) {
            push_check(&mut checks, "target_isolation", false, e.to_string());
            return Ok(deny_reply(e.code(), e.to_string(), None, None, checks));
        }
        if !sim_key.permits(tool, hid) {
            let msg = format!("主机 '{hid}' 未勾选授权给此密钥");
            push_check(&mut checks, "target_isolation", false, msg.clone());
            return Ok(deny_reply("CLIENT_SCOPE", msg, None, None, checks));
        }
        if !sim_key.profile.permits_tool_on_host(tool, hid) {
            let role = sim_key.profile.host_role_label(hid).unwrap_or("custom");
            let missing = catalog::required_scope_for_tool(tool);
            let msg = format!("主机 '{hid}' 的角色预设 '{role}' 不包含工具 '{tool}'");
            push_check(&mut checks, "host_role", false, msg.clone());
            return Ok(deny_reply(
                "CLIENT_SCOPE",
                msg,
                (!missing.is_empty()).then_some(missing),
                None,
                checks,
            ));
        }
        push_check(
            &mut checks,
            "target_isolation",
            true,
            format!("主机 '{hid}' 属于工作空间 '{}' 且角色允许工具 '{tool}'", sim.workspace_id),
        );

        // Action filter check
        if let Some(allowed_ops) = sim.actions.get(tool)
            && let Some(op_val) = req
                .arguments
                .get("action")
                .or_else(|| req.arguments.get("compose_action"))
                .or_else(|| req.arguments.get("database_action"))
                .or_else(|| req.arguments.get("check"))
                .or_else(|| req.arguments.get("probe"))
                .and_then(Value::as_str)
            && !allowed_ops.iter().any(|o| o == op_val)
        {
            let msg = format!("子操作 '{op_val}' 不在工具 '{tool}' 的白名单中");
            push_check(&mut checks, "action_filter", false, msg.clone());
            return Ok(deny_reply("CLIENT_SCOPE", msg, None, None, checks));
        }

        // Check locked-vault & unattended SSH readiness
        let needs_ssh = catalog::uses_ssh(tool);
        let needs_vault = needs_ssh || matches!(tool, "terminal_list" | "terminal_tail" | "terminal_send" | "service_preview" | "service_deploy");
        if req.simulate_vault_locked && needs_vault {
            if !needs_ssh {
                let msg = format!("工具 '{tool}' 依赖已解锁的 Web 会话/凭据库，锁库状态下不可用");
                push_check(&mut checks, "vault_and_unattended", false, msg.clone());
                return Ok(deny_reply("VAULT_LOCKED", msg, None, None, checks));
            }
            if sim.run_mode == "manual" {
                let msg = "保险库已锁定，且当前密钥为「仅手动解锁」模式，禁止后台 SSH 执行".into();
                push_check(&mut checks, "vault_and_unattended", false, msg);
                return Ok(deny_reply(
                    "VAULT_LOCKED",
                    "保险库已锁定，且密钥处于「仅手动解锁」模式".into(),
                    None,
                    None,
                    checks,
                ));
            }
            if !unattended_ready {
                let msg = unattended_reason
                    .unwrap_or("服务端 [unattended] key_file 未就绪")
                    .to_owned();
                push_check(&mut checks, "vault_and_unattended", false, msg.clone());
                return Ok(deny_reply("UNATTENDED_NOT_READY", msg, None, None, checks));
            }
            let (jump, fp_opt): (Option<String>, Option<String>) = c.query_row(
                "SELECT h.jump_host_id, k.fingerprint FROM hosts h \
                 LEFT JOIN known_hosts k ON k.hostname=h.hostname AND k.port=h.port WHERE h.id=?",
                [hid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if jump.is_some() {
                let msg = format!("主机 '{hid}' 通过跳板机连接，不支持无人值守直连 SSH");
                push_check(&mut checks, "vault_and_unattended", false, msg.clone());
                return Ok(deny_reply("UNATTENDED_UNAVAILABLE", msg, None, None, checks));
            }
            if fp_opt.is_none() {
                let msg = format!("主机 '{hid}' 尚未确认 SSH 指纹，需先批量确认 TOFU 指纹");
                push_check(&mut checks, "vault_and_unattended", false, msg.clone());
                return Ok(deny_reply("FINGERPRINT_UNVERIFIED", msg, None, None, checks));
            }
            if !sim.is_draft {
                let has_ssh_grant: bool = c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM client_ssh_grants WHERE key_id=? AND host_id=? AND locked=0)",
                    params![sim.key_id, hid],
                    |r| r.get(0),
                )?;
                if !has_ssh_grant {
                    let msg = format!("主机 '{hid}' 尚未签发独立的后台 SSH 托付密钥");
                    push_check(&mut checks, "vault_and_unattended", false, msg.clone());
                    return Ok(deny_reply("VAULT_LOCKED", msg, None, None, checks));
                }
            }
            push_check(
                &mut checks,
                "vault_and_unattended",
                true,
                "后台独立 SSH 托付已就绪，锁库与重启后仍可执行".into(),
            );
        } else {
            push_check(
                &mut checks,
                "vault_and_unattended",
                true,
                if needs_vault {
                    "保险库已解锁，允许 SSH/凭据访问".into()
                } else {
                    "缓存/元数据工具不依赖 SSH 解密".into()
                },
            );
        }
    } else if matches!(tool, "hosts_list" | "fleet_status" | "job_logs" | "request_wait" | "request_status") {
        push_check(&mut checks, "target_isolation", true, "无需绑定单台主机".into());
    } else {
        let msg = format!("工具 '{tool}' 需要选择目标主机进行模拟");
        push_check(&mut checks, "target_isolation", false, msg.clone());
        return Ok(deny_reply("BAD_REQUEST", msg, None, None, checks));
    }

    // Check high-risk host guardrails
    if let Some((guardrail_name, policy)) = match_host_guardrail(&sim.guardrails, tool, &req.arguments) {
        match policy {
            GuardrailPolicy::Deny => {
                let msg = format!("命中安全护栏 {guardrail_name} = 禁止，操作被拦截");
                push_check(&mut checks, "guardrail", false, msg.clone());
                return Ok(deny_reply("GUARDRAIL_DENIED", msg, None, Some(guardrail_name), checks));
            }
            GuardrailPolicy::Approval => {
                push_check(
                    &mut checks,
                    "guardrail",
                    true,
                    format!("命中安全护栏 {guardrail_name} = OpsLink 面板审批"),
                );
                return Ok(json!({
                    "decision": "approval",
                    "reason_code": "APPROVAL_REQUIRED",
                    "reason": format!("命中高危策略 ({guardrail_name})，需管理员在 OpsLink 面板审批后执行"),
                    "missing_scope": null,
                    "guardrail": guardrail_name,
                    "vault_locked_simulated": req.simulate_vault_locked,
                    "run_mode": sim.run_mode,
                    "effective_mode": "approval",
                    "checks": checks,
                }));
            }
            GuardrailPolicy::Allow => {
                push_check(
                    &mut checks,
                    "guardrail",
                    true,
                    format!("命中安全护栏 {guardrail_name} = 直接放行"),
                );
                return Ok(json!({
                    "decision": "allow",
                    "reason_code": "OK",
                    "reason": format!("高危护栏 ({guardrail_name}) 已配置为直接放行"),
                    "missing_scope": null,
                    "guardrail": guardrail_name,
                    "vault_locked_simulated": req.simulate_vault_locked,
                    "run_mode": sim.run_mode,
                    "effective_mode": "direct",
                    "checks": checks,
                }));
            }
        }
    }

    // Ordinary queued tools respect key.direct
    let queued = matches!(
        tool,
        "terminal_send"
            | "server_exec"
            | "container_action"
            | "file_read"
            | "file_list"
            | "compose_action"
            | "postgres_action"
            | "service_deploy"
    );
    if queued && !sim.direct {
        push_check(
            &mut checks,
            "write_mode",
            true,
            "密钥未开启常规变更直通，需面板审批后执行".into(),
        );
        return Ok(json!({
            "decision": "approval",
            "reason_code": "APPROVAL_REQUIRED",
            "reason": "该操作需在 OpsLink 面板审批后执行",
            "missing_scope": null,
            "guardrail": null,
            "vault_locked_simulated": req.simulate_vault_locked,
            "run_mode": sim.run_mode,
            "effective_mode": "approval",
            "checks": checks,
        }));
    }

    Ok(json!({
        "decision": "allow",
        "reason_code": "OK",
        "reason": "所有权限、隔离与护栏检查通过，允许直接放行",
        "missing_scope": null,
        "guardrail": null,
        "vault_locked_simulated": req.simulate_vault_locked,
        "run_mode": sim.run_mode,
        "effective_mode": "direct",
        "checks": checks,
    }))
}

#[derive(Deserialize)]
struct CloudResealRequest {
    owner_ws: String,
    account_id: String,
}

async fn reseal_cloud_account(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<CloudResealRequest>,
) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username.clone();
    let admin_epoch = auth
        .session
        .identity
        .grant
        .clone()
        .ok_or(AppError::VaultLocked)?;
    let sid = auth.session.token_hash.clone();
    let owner_ws = req.owner_ws.trim().to_owned();
    let account_id = req.account_id.trim().to_owned();
    if owner_ws.is_empty() || account_id.is_empty() {
        return Err(bad("owner_ws and account_id are required"));
    }

    let (_, ready, reason) = unattended::check_readiness(&st).await;
    if !ready {
        return Err(AppError::Structured {
            status: StatusCode::PRECONDITION_FAILED,
            code: "UNATTENDED_NOT_READY".into(),
            message: reason.unwrap_or_else(|| {
                "Server unattended key_file is not configured or unreadable".into()
            }),
            details: json!({"unattended_ready": false}),
        });
    }

    struct ResealCandidate {
        key_kind: String,
        key_id: String,
        workspace_id: String,
        key_name: String,
        aad: String,
        encrypted: String,
    }

    let owner_q = owner.clone();
    let ows_q = owner_ws.clone();
    let aid_q = account_id.clone();
    let candidates: Vec<ResealCandidate> = st
        .db
        .with_conn(move |c| {
            verify_admin_workspace_manage(c, &owner_q, &ows_q)?;
            let mut stmt = c.prepare(
                "SELECT g.key_kind, g.key_id, p.workspace_id, \
                        CASE WHEN g.key_kind='client' THEN coalesce(ck.name, g.key_id) \
                             ELSE coalesce(wk.name, g.key_id) END AS key_name \
                 FROM access_key_cloud_grants g \
                 JOIN access_key_profiles p ON p.key_kind = g.key_kind AND p.key_id = g.key_id \
                 LEFT JOIN client_keys ck ON g.key_kind = 'client' AND ck.id = g.key_id \
                 LEFT JOIN client_access ca ON g.key_kind = 'client' AND ca.key_id = g.key_id \
                 LEFT JOIN ws_keys wk ON g.key_kind = 'workspace' AND wk.id = g.key_id \
                 LEFT JOIN ws_services ws ON g.key_kind = 'workspace' AND ws.ws = wk.ws AND ws.id = wk.service_id \
                 WHERE g.owner_ws = ?1 AND g.account_id = ?2 \
                   AND p.run_mode = 'unattended' \
                   AND ( \
                     (g.key_kind = 'client' AND ck.id IS NOT NULL AND ck.revoked IS NULL AND ck.expires > unixepoch() AND coalesce(ca.disabled, 0) = 0) \
                     OR \
                     (g.key_kind = 'workspace' AND wk.id IS NOT NULL AND wk.revoked IS NULL AND wk.disabled = 0 AND wk.expires > unixepoch() AND coalesce(ws.disabled, 0) = 0) \
                   )",
            )?;
            let rows: Vec<(String, String, String, String)> = stmt
                .query_map(params![ows_q, aid_q], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<Result<_, _>>()?;
            let mut out = Vec::new();
            for (key_kind, key_id, workspace_id, key_name) in rows {
                if let Ok(acct) = load_account_for_sealing(c, &workspace_id, &aid_q) {
                    if acct.owner_ws == ows_q {
                        out.push(ResealCandidate {
                            key_kind,
                            key_id,
                            workspace_id,
                            key_name,
                            aad: acct.aad,
                            encrypted: acct.encrypted,
                        });
                    }
                }
            }
            Ok(out)
        })
        .await?;

    let mut sealed_rows = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let plain = st
            .vault
            .decrypt(cand.aad.as_bytes(), &cand.encrypted)
            .await?;
        let sealed = unattended::seal_cloud_grant(
            &st,
            &cand.key_kind,
            &cand.key_id,
            &cand.workspace_id,
            &owner_ws,
            &account_id,
            &cand.aad,
            &cand.encrypted,
            &plain,
        )
        .await?;
        sealed_rows.push((cand.key_kind, cand.key_id, cand.workspace_id, cand.key_name, sealed));
    }

    if st.vault.epoch().await.as_deref() != Some(admin_epoch.as_str()) {
        return Err(AppError::VaultLocked);
    }

    let owner_tx = owner.clone();
    let aid_tx = account_id.clone();
    let ows_tx = owner_ws.clone();
    let summary: Vec<Value> = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            if !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM identities i JOIN sessions s ON s.token_hash=i.token \
                 JOIN users u USING(username) \
                 WHERE i.token=? AND i.username=? AND i.grant_epoch=? \
                 AND u.role='admin' AND u.disabled=0 AND unixepoch(s.expires_at)>unixepoch())",
                params![sid, owner_tx, admin_epoch],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(unauthorized());
            }
            let mut out = Vec::new();
            for (kind, kid, ws_id, name, sealed) in sealed_rows {
                let updated = tx.execute(
                    "UPDATE access_key_cloud_grants \
                     SET generation=?1, epoch=?2, binding=?3, sealed=?4, updated_at=unixepoch() \
                     WHERE key_kind=?5 AND key_id=?6 AND owner_ws=?7 AND account_id=?8",
                    params![
                        sealed.generation,
                        sealed.epoch,
                        sealed.binding,
                        sealed.sealed,
                        kind,
                        kid,
                        ows_tx,
                        aid_tx,
                    ],
                )?;
                if updated == 1 {
                    if kind == "client" {
                        let _ = audit(&tx, &kid, &owner_tx, "key.cloud_reseal", None, "ok");
                    }
                    out.push(json!({
                        "key_kind": kind,
                        "key_id": kid,
                        "workspace_id": ws_id,
                        "name": name,
                    }));
                }
            }
            tx.commit()?;
            Ok(out)
        })
        .await?;

    Ok(Json(json!({
        "ok": true,
        "owner_ws": owner_ws,
        "account_id": account_id,
        "resealed": summary.len(),
        "keys": summary,
    })))
}

#[derive(Deserialize)]
struct GithubResealRequest {
    account_id: String,
}

async fn reseal_github_account(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<GithubResealRequest>,
) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username.clone();
    let admin_epoch = auth
        .session
        .identity
        .grant
        .clone()
        .ok_or(AppError::VaultLocked)?;
    let sid = auth.session.token_hash.clone();
    let account_id = req.account_id.trim().to_owned();
    if account_id.is_empty() {
        return Err(bad("account_id is required"));
    }

    let (_, ready, reason) = unattended::check_readiness(&st).await;
    if !ready {
        return Err(AppError::Structured {
            status: StatusCode::PRECONDITION_FAILED,
            code: "UNATTENDED_NOT_READY".into(),
            message: reason.unwrap_or_else(|| {
                "Server unattended key_file is not configured or unreadable".into()
            }),
            details: json!({"unattended_ready": false}),
        });
    }

    let mat = github::load_github_account_for_sealing(&st, &account_id).await?;
    let owner_q = owner.clone();
    let aid_q = account_id.clone();
    let candidates: Vec<(String, String, String, String)> = st
        .db
        .with_conn(move |c| {
            let mut stmt = c.prepare(
                "SELECT g.key_kind, g.key_id, p.workspace_id, \
                        CASE WHEN g.key_kind='client' THEN coalesce(ck.name, g.key_id) \
                             ELSE coalesce(wk.name, g.key_id) END AS key_name \
                 FROM access_key_github_grants g \
                 JOIN access_key_profiles p ON p.key_kind = g.key_kind AND p.key_id = g.key_id \
                 LEFT JOIN client_keys ck ON g.key_kind = 'client' AND ck.id = g.key_id \
                 LEFT JOIN client_access ca ON g.key_kind = 'client' AND ca.key_id = g.key_id \
                 LEFT JOIN ws_keys wk ON g.key_kind = 'workspace' AND wk.id = g.key_id \
                 LEFT JOIN ws_services ws ON g.key_kind = 'workspace' AND ws.ws = wk.ws AND ws.id = wk.service_id \
                 LEFT JOIN ws_members wm ON g.key_kind = 'workspace' AND wm.ws = wk.ws AND wm.username = ?2 AND wm.disabled = 0 AND wm.role IN ('owner','admin') \
                 WHERE g.account_id = ?1 \
                   AND p.run_mode = 'unattended' \
                   AND ( \
                     (g.key_kind = 'client' AND ck.id IS NOT NULL AND ck.owner = ?2 AND ck.revoked IS NULL AND ck.expires > unixepoch() AND coalesce(ca.disabled, 0) = 0) \
                     OR \
                     (g.key_kind = 'workspace' AND wk.id IS NOT NULL AND wm.username IS NOT NULL AND wk.revoked IS NULL AND wk.disabled = 0 AND wk.expires > unixepoch() AND coalesce(ws.disabled, 0) = 0) \
                   )",
            )?;
            let rows = stmt
                .query_map(params![aid_q, owner_q], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?;

    let mut sealed_rows = Vec::with_capacity(candidates.len());
    for (key_kind, key_id, workspace_id, key_name) in candidates {
        let sealed = unattended::seal_github_grant(
            &st,
            &key_kind,
            &key_id,
            &mat.account_id,
            &mat.aad,
            &mat.encrypted,
            &mat.app_fingerprint,
            &mat.plain_json,
        )
        .await?;
        sealed_rows.push((key_kind, key_id, workspace_id, key_name, sealed));
    }

    if st.vault.epoch().await.as_deref() != Some(admin_epoch.as_str()) {
        return Err(AppError::VaultLocked);
    }

    let owner_tx = owner.clone();
    let aid_tx = account_id.clone();
    let summary: Vec<Value> = st
        .db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            if !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM identities i JOIN sessions s ON s.token_hash=i.token \
                 JOIN users u USING(username) \
                 WHERE i.token=? AND i.username=? AND i.grant_epoch=? \
                 AND u.role='admin' AND u.disabled=0 AND unixepoch(s.expires_at)>unixepoch())",
                params![sid, owner_tx, admin_epoch],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(unauthorized());
            }
            let mut out = Vec::new();
            for (kind, kid, ws_id, name, sealed) in sealed_rows {
                let updated = tx.execute(
                    "UPDATE access_key_github_grants \
                     SET generation=?1, epoch=?2, binding=?3, sealed=?4, updated_at=unixepoch() \
                     WHERE key_kind=?5 AND key_id=?6 AND account_id=?7",
                    params![
                        sealed.generation,
                        sealed.epoch,
                        sealed.binding,
                        sealed.sealed,
                        kind,
                        kid,
                        aid_tx,
                    ],
                )?;
                if updated == 1 {
                    if kind == "client" {
                        let _ = audit(&tx, &kid, &owner_tx, "key.github_reseal", None, "ok");
                    }
                    out.push(json!({
                        "key_kind": kind,
                        "key_id": kid,
                        "workspace_id": ws_id,
                        "name": name,
                    }));
                }
            }
            tx.commit()?;
            Ok(out)
        })
        .await?;

    Ok(Json(json!({
        "ok": true,
        "account_id": account_id,
        "resealed": summary.len(),
        "keys": summary,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request},
    };
    use tower::ServiceExt;

    async fn http_json(
        app: &Router,
        method: Method,
        uri: &str,
        cookie: Option<&str>,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(c) = cookie {
            req = req.header("cookie", c);
        }
        if let Some(b) = bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        let body = match body {
            Some(v) => {
                req = req.header("content-type", "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 512 * 1024).await.unwrap();
        let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, val)
    }

    async fn setup_admin_session(st: &AppState) -> String {
        let raw_cookie = "test-admin-session-token-310";
        let hash = hash_session_token(raw_cookie);
        let epoch = st.vault.epoch().await.expect("vault unlocked");
        let now = chrono::Utc::now();
        let exp = (now + chrono::Duration::hours(2)).to_rfc3339();
        let now_s = now.to_rfc3339();
        st.db
            .with_conn(move |c| {
                c.execute_batch(
                    "INSERT OR IGNORE INTO users(username,role,password) VALUES('admin','admin','$argon2id$v=19$m=19456,t=2,p=1$stub$stub');
                     INSERT OR IGNORE INTO ws_members(ws,username,role,group_ids) VALUES('personal','admin','owner','[]');",
                )?;
                c.execute(
                    "INSERT OR REPLACE INTO sessions(token_hash,created_at,expires_at,last_seen_at) VALUES(?,?,?,?)",
                    params![hash, now_s, exp, now_s],
                )?;
                c.execute(
                    "INSERT OR REPLACE INTO identities(token,username,grant_epoch) VALUES(?,?,?)",
                    params![hash, "admin", epoch],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        format!("aegis_session={raw_cookie}")
    }

    #[tokio::test]
    async fn access_center_e2e_compat_atomic_unattended_restart_isolation_dryrun_and_request_id() -> AppResult<()> {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let db_path = data_dir.join("opslink.db");
        let key_file = dir.path().join("unattended.key");
        let raw_secret: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(13));
        std::fs::write(&key_file, raw_secret).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let _key_guard = crate::security::unattended::lock_test_key_file(key_file.clone()).await;

        let mut cfg = crate::config::Config::from_env();
        cfg.data_dir = data_dir.clone();
        let db = Database::open(&db_path)?;
        let st = AppState::new(cfg.clone(), db.clone());
        st.vault
            .setup(&db, zeroize::Zeroizing::new("passphrase-310".into()))
            .await?;
        let cookie = setup_admin_session(&st).await;

        // Seed 2 hosts (h1 verified TOFU, h2 unverified TOFU), 2 workspaces (personal, ws-b),
        // 3 cloud accounts (cf-personal, cf-ws-b-unshared, cf-ws-b-shared),
        // and legacy olk_ + legacy ows_ keys (without access_key_profiles rows).
        let enc_pw_h1 = st.vault.encrypt(b"host:h1:password", "ssh-pw-h1").await?;
        let enc_pw_h2 = st.vault.encrypt(b"host:h2:password", "ssh-pw-h2").await?;
        let enc_pw_hb = st.vault.encrypt(b"host:hb:password", "ssh-pw-hb").await?;

        let cf_p_aad = json!(["opslink-cloud-v1","personal","cf-p","default","cloudflare","",[],null]).to_string();
        let cf_p_enc = st
            .vault
            .encrypt(cf_p_aad.as_bytes(), &json!({"token":"cf-token-personal-123456"}).to_string())
            .await?;
        let cf_b_aad = json!(["opslink-cloud-v1","ws-b","cf-b","g-b","cloudflare","",[],null]).to_string();
        let cf_b_enc = st
            .vault
            .encrypt(cf_b_aad.as_bytes(), &json!({"token":"cf-token-wsb-123456"}).to_string())
            .await?;
        let cf_s_aad = json!(["opslink-cloud-v1","ws-b","cf-s","g-b","cloudflare","",[],null]).to_string();
        let cf_s_enc = st
            .vault
            .encrypt(cf_s_aad.as_bytes(), &json!({"token":"cf-token-shared-123456"}).to_string())
            .await?;

        let legacy_olk = "olk_legacy0000000000000000000000000000000000000";
        let legacy_ows = "ows_legacy0000000000000000000000000000000000000";
        assert_eq!(legacy_olk.len(), 47);
        assert_eq!(legacy_ows.len(), 47);
        let d_legacy_olk = hash_session_token(legacy_olk);
        let d_legacy_ows = hash_session_token(legacy_ows);

        let cf_p_enc_seed = cf_p_enc.clone();
        db.with_conn(move |c| {
            c.execute_batch(
                "INSERT INTO ws_spaces(id,name,kind,organization) VALUES('ws-b','Team B','team','Ops');
                 INSERT INTO ws_members(ws,username,role,group_ids) VALUES('ws-b','admin','owner','[]');
                 INSERT INTO ws_groups(ws,id,name,project,environment) VALUES('ws-b','g-b','Group B','Ops','production');",
            )?;
            c.execute(
                "INSERT INTO hosts(id,name,hostname,port,username,auth_type,encrypted_password,tags,notes,created_at,updated_at) \
                 VALUES('h1','Prod-1','10.0.0.1',22,'root','password',?,'[\"prod\"]','','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                [&enc_pw_h1],
            )?;
            c.execute(
                "INSERT INTO hosts(id,name,hostname,port,username,auth_type,encrypted_password,tags,notes,created_at,updated_at) \
                 VALUES('h2','Prod-2','10.0.0.2',22,'root','password',?,'[\"prod\"]','','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                [&enc_pw_h2],
            )?;
            c.execute(
                "INSERT INTO hosts(id,name,hostname,port,username,auth_type,encrypted_password,tags,notes,created_at,updated_at) \
                 VALUES('hb','TeamB-Host','10.0.0.9',22,'root','password',?,'[\"team-b\"]','','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                [&enc_pw_hb],
            )?;
            c.execute(
                "INSERT INTO ws_resources(ws,id,group_id,kind,name,external_id,state) VALUES('ws-b','res-hb','g-b','host','TeamB-Host','hb','online')",
                [],
            )?;
            c.execute(
                "INSERT INTO known_hosts(hostname,port,algorithm,fingerprint,first_seen_at,last_seen_at) \
                 VALUES('10.0.0.1',22,'ssh-ed25519','SHA256:verifiedHostOneFingerprint123456','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                [],
            )?;
            c.execute(
                "INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,encrypted,enabled,status) \
                 VALUES('personal','cf-p','default','Personal CF','cloudflare','',?,1,'synced')",
                [&cf_p_enc_seed],
            )?;
            c.execute(
                "INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,encrypted,enabled,status) \
                 VALUES('ws-b','cf-b','g-b','TeamB Secret CF','cloudflare','',?,1,'synced')",
                [&cf_b_enc],
            )?;
            c.execute(
                "INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,encrypted,enabled,status) \
                 VALUES('ws-b','cf-s','g-b','TeamB Shared CF','cloudflare','',?,1,'synced')",
                [&cf_s_enc],
            )?;
            // Share cf-s into personal as READ-ONLY
            c.execute(
                "INSERT INTO ws_cloud_shares(owner_ws,account_id,target_ws,target_group_id,allow_write,granted_by) \
                 VALUES('ws-b','cf-s','personal','default',0,'admin')",
                [],
            )?;
            // Legacy olk_ key (pre-3.1.0, no access_key_profiles row)
            c.execute(
                "INSERT INTO client_keys(id,owner,name,digest,hint,scopes,direct,expires) \
                 VALUES('legacy-k','admin','Legacy OLK',?,'olk_legacy0','[\"monitor\",\"cloud.read\"]',0,unixepoch()+7200)",
                [d_legacy_olk],
            )?;
            c.execute("INSERT INTO client_targets VALUES('legacy-k','h1')", [])?;
            // Legacy ows_ key (pre-3.1.0, no access_key_profiles row)
            c.execute(
                "INSERT INTO ws_services(ws,id,name,permissions,group_ids) VALUES('personal','svc-l','Legacy Svc','[\"cloud.read\"]','[\"default\"]')",
                [],
            )?;
            c.execute(
                "INSERT INTO ws_keys(id,ws,service_id,name,hint,digest,expires,permissions,group_ids,host_ids) \
                 VALUES('legacy-wk','personal','svc-l','Legacy OWS','ows_legacy',?,unixepoch()+7200,'[\"cloud.read\"]','[\"default\"]','[]')",
                [d_legacy_ows],
            )?;
            Ok(())
        })
        .await?;

        let app = crate::build_router(st.clone());

        // --- TEST 1: Workspaces OpenAPI version matches crate version ---
        let (st_oa, _, oa_doc) = http_json(&app, Method::GET, "/api/v1/workspaces/openapi.json", None, None, None).await;
        assert_eq!(st_oa, StatusCode::OK);
        assert_eq!(oa_doc["info"]["version"], env!("CARGO_PKG_VERSION"));

        // --- TEST 2: Legacy olk_ & ows_ seamless compatibility + unified listing + live edit ---
        let (s1, _, who_olk) = http_json(&app, Method::GET, "/api/v1/client/whoami", None, Some(legacy_olk), None).await;
        assert_eq!(s1, StatusCode::OK);
        assert_eq!(who_olk["key_id"], "legacy-k");
        assert_eq!(who_olk["server_version"], env!("CARGO_PKG_VERSION"));

        let (s2, _, who_ows) = http_json(&app, Method::GET, "/api/v1/client/whoami", None, Some(legacy_ows), None).await;
        assert_eq!(s2, StatusCode::OK);
        assert_eq!(who_ows["key_id"], "workspace:legacy-wk");

        let (s3, _, ov) = http_json(&app, Method::GET, "/api/v1/access-center/overview", Some(&cookie), None, None).await;
        assert_eq!(s3, StatusCode::OK);
        assert_eq!(ov["unattended"]["ready"], true);
        let keys_arr = ov["keys"].as_array().unwrap();
        assert!(keys_arr.iter().any(|k| k["kind"] == "client" && k["id"] == "legacy-k"));
        assert!(keys_arr.iter().any(|k| k["kind"] == "workspace" && k["id"] == "legacy-wk"));

        // Edit legacy ows_ key via Access Center -> grant cf-p read_write, verify MCP immediately refreshes!
        let upgrade=json!({
                "version": 1,
                "name": "Legacy OWS Upgraded",
                "note": "Upgraded in 3.1.0",
                "workspace_id": "personal",
                "run_mode": "unattended",
                "cloud_grants": [
                    {"account_id": "cf-p", "permission_preset": "delete_approval"}
                ],
                "guardrails": {"delete_cloud": "approval", "force_container": "approval", "dangerous_shell": "approval"}
            });
        let (refused,_,_) = http_json(&app, Method::PUT,
            "/api/v1/access-center/keys/workspace/legacy-wk",Some(&cookie),None,Some(upgrade.clone())).await;
        assert_eq!(refused,StatusCode::FORBIDDEN);
        st.db.with_conn(|c| {
            // Only an explicit service change may raise the key's ceiling.
            assert_eq!(c.execute(r#"UPDATE ws_services SET permissions='["cloud.read","cloud.write"]'
                WHERE id='svc-l' AND permissions='["cloud.read"]'"#,[])?,1);
            Ok(())
        }).await?;
        let (s4, _, upd_ws) = http_json(
            &app,
            Method::PUT,
            "/api/v1/access-center/keys/workspace/legacy-wk",
            Some(&cookie),
            None,
            Some(upgrade),
        )
        .await;
        assert_eq!(s4, StatusCode::OK, "{upd_ws}");
        assert_eq!(upd_ws["cloud_grants_count"], 1);
        let (s5, _, mcp_list) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(legacy_ows),
            Some(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})),
        )
        .await;
        assert_eq!(s5, StatusCode::OK);
        let call_tool = mcp_list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "cloud_api_call")
            .unwrap();
        assert_eq!(call_tool["annotations"]["readOnlyHint"], false);

        // --- TEST 3: Atomic unattended create -> TOFU confirmation required for h2, then batch confirm + atomic seal ---
        let create_body = json!({
            "name": "AI Unattended Agent",
            "note": "Runs 24/7",
            "workspace_id": "personal",
            "days": 30,
            "run_mode": "unattended",
            "direct": true,
            "host_ids": ["h1", "h2"],
            "host_preset": "custom",
            "host_roles": {
                "h1": {"preset": "full", "tools": []},
                "h2": {"preset": "readonly", "tools": []}
            },
            "cloud_grants": [
                {"account_id": "cf-p", "permission_preset": "delete_approval"},
                {"account_id": "cf-s", "permission_preset": "read"}
            ],
            "guardrails": {
                "delete_cloud": "approval",
                "force_container": "approval",
                "dangerous_shell": "deny"
            }
        });
        let (sc_need, hdr_need, err_need) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/keys",
            Some(&cookie),
            None,
            Some(create_body.clone()),
        )
        .await;
        assert_eq!(sc_need, StatusCode::CONFLICT);
        assert_eq!(err_need["code"], "FINGERPRINT_CONFIRMATION_REQUIRED");
        assert_eq!(
            err_need["request_id"].as_str().unwrap(),
            hdr_need.get("x-request-id").unwrap().to_str().unwrap()
        );
        assert_eq!(err_need["details"]["hosts"][0]["host_id"], "h2");

        // Now submit WITH batch TOFU confirmation for h2 -> atomic save succeeds!
        let mut create_confirmed = create_body.clone();
        create_confirmed["confirm_fingerprints"] = json!([
            {"host_id": "h2", "algorithm": "ssh-ed25519", "fingerprint": "SHA256:batchConfirmedHostTwoFp789012"}
        ]);
        let (sc_ok, _, created) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/keys",
            Some(&cookie),
            None,
            Some(create_confirmed),
        )
        .await;
        assert_eq!(sc_ok, StatusCode::OK, "{created}");
        let unattended_id = created["id"].as_str().unwrap().to_owned();
        let unattended_tok = created["token"].as_str().unwrap().to_owned();
        assert_eq!(created["ssh_grants_count"], 2);
        assert_eq!(created["cloud_grants_count"], 2);

        // Verify unchecking h2 & cf-s automatically revokes their SSH + result + cloud grants (no zombies)!
        let (su_ok, _, updated) = http_json(
            &app,
            Method::PUT,
            &format!("/api/v1/access-center/keys/client/{unattended_id}"),
            Some(&cookie),
            None,
            Some(json!({
                "version": 1,
                "name": "AI Unattended Agent",
                "note": "Narrowed to h1 + cf-p",
                "workspace_id": "personal",
                "run_mode": "unattended",
                "direct": true,
                "host_ids": ["h1"],
                "host_preset": "full",
                "host_roles": {"h1": {"preset": "full", "tools": []}},
                "cloud_grants": [
                    {"account_id": "cf-p", "permission_preset": "delete_approval"}
                ],
                "guardrails": {
                    "delete_cloud": "approval",
                    "force_container": "approval",
                    "dangerous_shell": "deny"
                }
            })),
        )
        .await;
        assert_eq!(su_ok, StatusCode::OK, "{updated}");
        assert_eq!(updated["ssh_grants_count"], 1);
        assert_eq!(updated["cloud_grants_count"], 1);
        let uid_check = unattended_id.clone();
        let (ssh_cnt, res_cnt, cld_cnt): (i64, i64, i64) = db
            .with_conn(move |c| {
                Ok((
                    c.query_row("SELECT count(*) FROM client_ssh_grants WHERE key_id=?", [&uid_check], |r| r.get(0))?,
                    c.query_row("SELECT count(*) FROM client_result_grants WHERE key_id=?", [&uid_check], |r| r.get(0))?,
                    c.query_row("SELECT count(*) FROM access_key_cloud_grants WHERE key_kind='client' AND key_id=? AND sealed IS NOT NULL", [&uid_check], |r| r.get(0))?,
                ))
            })
            .await?;
        assert_eq!((ssh_cnt, res_cnt, cld_cnt), (1, 1, 1));

        // Create a MANUAL mode key on h1 + cf-p
        let (sm_ok, _, manual_created) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/keys",
            Some(&cookie),
            None,
            Some(json!({
                "name": "Manual Ops Key",
                "workspace_id": "personal",
                "days": 30,
                "run_mode": "manual",
                "direct": true,
                "host_ids": ["h1"],
                "host_preset": "full",
                "host_roles": {"h1": {"preset": "full", "tools": []}},
                "cloud_grants": [{"account_id": "cf-p", "permission_preset": "read_write"}],
                "guardrails": {"delete_cloud": "allow", "force_container": "allow", "dangerous_shell": "allow"}
            })),
        )
        .await;
        assert_eq!(sm_ok, StatusCode::OK, "{manual_created}");
        let manual_tok = manual_created["token"].as_str().unwrap().to_owned();
        assert_eq!(manual_created["ssh_grants_count"], 0);
        assert_eq!(manual_created["cloud_grants_count"], 0);

        // --- TEST 4: Cross-workspace isolation & share write-cap enforcement ---
        // Attempt to bind unshared ws-b cloud account (cf-b) to personal key -> 403 WORKSPACE_SCOPE + request_id
        let (sx1, hx1, ex1) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/keys",
            Some(&cookie),
            None,
            Some(json!({
                "name": "Cross WS Leak Attempt",
                "workspace_id": "personal",
                "days": 7,
                "run_mode": "manual",
                "cloud_grants": [{"account_id": "cf-b", "permission_preset": "read"}]
            })),
        )
        .await;
        assert_eq!(sx1, StatusCode::FORBIDDEN);
        assert_eq!(ex1["code"], "WORKSPACE_SCOPE");
        assert_eq!(
            ex1["request_id"].as_str().unwrap(),
            hx1.get("x-request-id").unwrap().to_str().unwrap()
        );

        // Attempt to escalate read-only shared cloud account (cf-s) to read_write -> 403 CLIENT_SCOPE
        let (sx2, _, ex2) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/keys",
            Some(&cookie),
            None,
            Some(json!({
                "name": "Shared Escalation Attempt",
                "workspace_id": "personal",
                "days": 7,
                "run_mode": "manual",
                "cloud_grants": [{"account_id": "cf-s", "permission_preset": "read_write"}]
            })),
        )
        .await;
        assert_eq!(sx2, StatusCode::FORBIDDEN);
        assert_eq!(ex2["code"], "CLIENT_SCOPE");

        // Attempt to attach host h1 (not in ws-b) to a ws-b key -> 403 WORKSPACE_SCOPE
        let (sx3, _, ex3) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/keys",
            Some(&cookie),
            None,
            Some(json!({
                "name": "WS-B Wrong Host",
                "workspace_id": "ws-b",
                "days": 7,
                "run_mode": "manual",
                "host_ids": ["h1"],
                "host_preset": "readonly"
            })),
        )
        .await;
        assert_eq!(sx3, StatusCode::FORBIDDEN);
        assert_eq!(ex3["code"], "WORKSPACE_SCOPE");

        // --- TEST 5: Dry-Run accuracy (guardrails, locked vault, host roles, cross-workspace) ---
        let (sd1, _, dr1) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/dry-run",
            Some(&cookie),
            None,
            Some(json!({
                "key_kind": "client",
                "key_id": unattended_id,
                "simulate_vault_locked": true,
                "tool": "server_exec",
                "host_id": "h1",
                "arguments": {"command": "rm -rf /tmp/test"}
            })),
        )
        .await;
        assert_eq!(sd1, StatusCode::OK);
        assert_eq!(dr1["decision"], "deny");
        assert_eq!(dr1["reason_code"], "GUARDRAIL_DENIED");
        assert_eq!(dr1["guardrail"], "dangerous_shell");

        let (sd2, _, dr2) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/dry-run",
            Some(&cookie),
            None,
            Some(json!({
                "key_kind": "client",
                "key_id": unattended_id,
                "simulate_vault_locked": true,
                "tool": "file_read",
                "host_id": "h1",
                "arguments": {"path": "/etc/hostname"}
            })),
        )
        .await;
        assert_eq!(sd2, StatusCode::OK);
        assert_eq!(dr2["decision"], "allow");

        let (sd3, _, dr3) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/dry-run",
            Some(&cookie),
            None,
            Some(json!({
                "key_kind": "client",
                "key_id": manual_created["id"],
                "simulate_vault_locked": true,
                "tool": "file_read",
                "host_id": "h1",
                "arguments": {"path": "/etc/hostname"}
            })),
        )
        .await;
        assert_eq!(sd3, StatusCode::OK);
        assert_eq!(dr3["decision"], "deny");
        assert_eq!(dr3["reason_code"], "VAULT_LOCKED");

        let (sd4, _, dr4) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/dry-run",
            Some(&cookie),
            None,
            Some(json!({
                "key_kind": "client",
                "key_id": unattended_id,
                "simulate_vault_locked": true,
                "tool": "cloud_api_call",
                "account_id": "cf-p",
                "arguments": {"method": "DELETE", "path": "/zones/z1/dns_records/r1"}
            })),
        )
        .await;
        assert_eq!(sd4, StatusCode::OK);
        assert_eq!(dr4["decision"], "approval");
        assert_eq!(dr4["guardrail"], "delete_cloud");

        // --- TEST 6: Simulate Web logout + Vault Lock + Full Server Restart ---
        let (sl, _, _) = http_json(&app, Method::POST, "/api/v1/auth/logout", Some(&cookie), None, None).await;
        assert_eq!(sl, StatusCode::OK);
        st.vault.lock().await;
        drop(app);
        drop(st);
        drop(db);

        // Fresh restarted AppState with LOCKED vault and NO browser sessions
        let restarted_db = Database::open(&db_path)?;
        let restarted_st = AppState::new(cfg, restarted_db.clone());
        assert!(!restarted_st.vault.is_unlocked().await);
        let restarted_app = crate::build_router(restarted_st.clone());

        // 6a. Unattended key can open delegated SSH/SFTP vault for h1 & decrypt h1 credential while locked!
        let scoped_h1 = unattended::scope(&restarted_st, &unattended_id, "h1").await?;
        let h1_rec = restarted_db.get_host("h1".into()).await?.unwrap();
        let decrypted_ssh_pw = scoped_h1
            .vault
            .decrypt(b"host:h1:password", h1_rec.encrypted_password.as_deref().unwrap())
            .await?;
        assert_eq!(decrypted_ssh_pw.as_str(), "ssh-pw-h1");

        // 6b. Unattended key can decrypt authorized cloud account cf-p while locked!
        let (cg_gen, cg_bind, cg_sealed): (String, String, String) = restarted_db
            .with_conn({
                let uid = unattended_id.clone();
                move |c| {
                    Ok(c.query_row(
                        "SELECT generation, binding, sealed FROM access_key_cloud_grants WHERE key_kind='client' AND key_id=? AND account_id='cf-p'",
                        [uid],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )?)
                }
            })
            .await?;
        let decrypted_cloud = unattended::open_cloud_grant(
            &restarted_st,
            "client",
            &unattended_id,
            "personal",
            "personal",
            "cf-p",
            &cf_p_aad,
            &cf_p_enc,
            &cg_gen,
            &cg_bind,
            &cg_sealed,
        )
        .await?;
        assert!(decrypted_cloud.contains("cf-token-personal-123456"));

        // 6c. Unattended key submits cloud DELETE while locked -> enters OpsLink panel approval (not VAULT_LOCKED!)
        let (s_cd, _, v_cd) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/tools/cloud_api_call",
            None,
            Some(&unattended_tok),
            Some(json!({"account_id": "cf-p", "method": "DELETE", "path": "/zones/z1/dns_records/r9", "request_id": "unatt-del-1"})),
        )
        .await;
        assert_eq!(s_cd, StatusCode::OK, "{v_cd}");
        assert_eq!(v_cd["status"], "pending");
        assert_eq!(v_cd["mode"], "approval");
        assert_eq!(v_cd["svc"], true);

        // 6d. Unattended key lists ONLY explicitly authorized cloud account (cf-p, NOT unchecked cf-s or unshared cf-b)
        let (s_cl, _, v_cl) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/tools/cloud_accounts_list",
            None,
            Some(&unattended_tok),
            Some(json!({})),
        )
        .await;
        assert_eq!(s_cl, StatusCode::OK, "{v_cl}");
        let listed_ids: Vec<&str> = v_cl["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["account_id"].as_str().unwrap())
            .collect();
        assert_eq!(listed_ids, vec!["cf-p"]);

        // 6e. Unattended key calling unchecked host h2 -> 403 CLIENT_SCOPE + matching request_id
        let (s_uh, h_uh, v_uh) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/tools/file_read",
            None,
            Some(&unattended_tok),
            Some(json!({"host_id": "h2", "path": "/etc/hostname", "request_id": "unauth-h2"})),
        )
        .await;
        assert_eq!(s_uh, StatusCode::FORBIDDEN);
        assert_eq!(v_uh["code"], "CLIENT_SCOPE");
        assert_eq!(
            v_uh["request_id"].as_str().unwrap(),
            h_uh.get("x-request-id").unwrap().to_str().unwrap()
        );

        // 6f. Unattended key calling dangerous shell on h1 -> 403 GUARDRAIL_DENIED + matching request_id
        let (s_dg, h_dg, v_dg) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/tools/server_exec",
            None,
            Some(&unattended_tok),
            Some(json!({"host_id": "h1", "command": "rm -rf /tmp/boom", "request_id": "dg-1"})),
        )
        .await;
        assert_eq!(s_dg, StatusCode::FORBIDDEN);
        assert_eq!(v_dg["code"], "GUARDRAIL_DENIED");
        assert_eq!(
            v_dg["request_id"].as_str().unwrap(),
            h_dg.get("x-request-id").unwrap().to_str().unwrap()
        );

        // 6g. Unattended key calling unchecked cloud account cf-s via MCP -> isError=true + matching request_id
        let (s_mc, h_mc, v_mc) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(&unattended_tok),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "cloud_api_call",
                    "arguments": {"account_id": "cf-s", "method": "GET", "path": "/zones"}
                }
            })),
        )
        .await;
        assert_eq!(s_mc, StatusCode::OK);
        assert_eq!(v_mc["result"]["isError"], true);
        let x_rid = h_mc.get("x-request-id").unwrap().to_str().unwrap();
        assert_strict_mcp_call_tool_result(&v_mc, true);
        assert!(v_mc.get("request_id").is_none());
        assert!(v_mc["result"].get("request_id").is_none());
        assert_eq!(v_mc["result"]["structuredContent"]["error"]["code"], "CLIENT_SCOPE");
        assert_eq!(v_mc["result"]["structuredContent"]["error"]["request_id"], x_rid);
        let mc_text: Value = serde_json::from_str(
            v_mc["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(mc_text["request_id"], x_rid);

        // 6h. Manual key calling its authorized host (h1) AND cloud account (cf-p) while locked -> 423 VAULT_LOCKED + request_id
        let (s_mh, h_mh, v_mh) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/tools/file_read",
            None,
            Some(&manual_tok),
            Some(json!({"host_id": "h1", "path": "/etc/hostname", "request_id": "man-h1"})),
        )
        .await;
        assert_eq!(s_mh, StatusCode::LOCKED, "{v_mh}");
        assert_eq!(v_mh["code"], "VAULT_LOCKED");
        assert_eq!(v_mh["details"]["run_mode"], "manual");
        assert_eq!(
            v_mh["request_id"].as_str().unwrap(),
            h_mh.get("x-request-id").unwrap().to_str().unwrap()
        );

        let (s_mcl, h_mcl, v_mcl) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/tools/cloud_api_call",
            None,
            Some(&manual_tok),
            Some(json!({"account_id": "cf-p", "method": "GET", "path": "/zones"})),
        )
        .await;
        assert_eq!(s_mcl, StatusCode::LOCKED, "{v_mcl}");
        assert_eq!(v_mcl["code"], "VAULT_LOCKED");
        assert_eq!(v_mcl["details"]["run_mode"], "manual");
        assert_eq!(
            v_mcl["request_id"].as_str().unwrap(),
            h_mcl.get("x-request-id").unwrap().to_str().unwrap()
        );

        // 6i. MCP JSON-RPC protocol error keeps strict JSON-RPC envelope; request_id only in error.data & X-Request-Id
        let (s_me, h_me, v_me) = http_json(
            &restarted_app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(&unattended_tok),
            Some(json!({"jsonrpc": "2.0", "id": 7, "method": "nonexistent/method"})),
        )
        .await;
        assert_eq!(s_me, StatusCode::OK);
        let x_me = h_me.get("x-request-id").unwrap().to_str().unwrap();
        assert_strict_jsonrpc_envelope(&v_me, true);
        assert!(v_me.get("request_id").is_none());
        assert_eq!(v_me["error"]["data"]["request_id"], x_me);

        Ok(())
    }

    #[tokio::test]
    async fn access_center_per_host_roles_downgrade_and_lifecycle_actions() -> AppResult<()> {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let key_file = dir.path().join("unattended2.key");
        let raw_secret: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5));
        std::fs::write(&key_file, raw_secret).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let _key_guard = crate::security::unattended::lock_test_key_file(key_file).await;

        let mut cfg = crate::config::Config::from_env();
        cfg.data_dir = data_dir;
        let db = Database::open_in_memory()?;
        let st = AppState::new(cfg, db.clone());
        st.vault
            .setup(&db, zeroize::Zeroizing::new("passphrase-310-b".into()))
            .await?;
        let cookie = setup_admin_session(&st).await;

        let enc_h1 = st.vault.encrypt(b"host:h1:password", "pw1").await?;
        let enc_h2 = st.vault.encrypt(b"host:h2:password", "pw2").await?;
        let cf_aad = json!(["opslink-cloud-v1","personal","cf-1","default","cloudflare","",[],null]).to_string();
        let cf_enc = st.vault.encrypt(cf_aad.as_bytes(), &json!({"token":"cf-token-abc123456789"}).to_string()).await?;
        db.with_conn(move |c| {
            c.execute(
                "INSERT INTO hosts(id,name,hostname,port,username,auth_type,encrypted_password,tags,notes,created_at,updated_at) \
                 VALUES('h1','FullHost','10.0.0.1',22,'root','password',?,'[]','','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                [&enc_h1],
            )?;
            c.execute(
                "INSERT INTO hosts(id,name,hostname,port,username,auth_type,encrypted_password,tags,notes,created_at,updated_at) \
                 VALUES('h2','ReadOnlyHost','10.0.0.2',22,'root','password',?,'[]','','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                [&enc_h2],
            )?;
            c.execute_batch(
                "INSERT INTO known_hosts(hostname,port,algorithm,fingerprint,first_seen_at,last_seen_at) \
                 VALUES('10.0.0.1',22,'ssh-ed25519','SHA256:host1fp1234567890123456','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z'), \
                       ('10.0.0.2',22,'ssh-ed25519','SHA256:host2fp1234567890123456','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z');",
            )?;
            c.execute(
                "INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,encrypted,enabled,status) \
                 VALUES('personal','cf-1','default','CF','cloudflare','',?,1,'synced')",
                [&cf_enc],
            )?;
            Ok(())
        })
        .await?;

        let app = crate::build_router(st.clone());

        // Create unattended key with h1=full and h2=readonly + cf-1=read
        let (sc, _, created) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/keys",
            Some(&cookie),
            None,
            Some(json!({
                "name": "Mixed Role Key",
                "workspace_id": "personal",
                "days": 30,
                "run_mode": "unattended",
                "direct": true,
                "host_ids": ["h1", "h2"],
                "host_preset": "custom",
                "host_roles": {
                    "h1": {"preset": "full", "tools": []},
                    "h2": {"preset": "readonly", "tools": []}
                },
                "cloud_grants": [{"account_id": "cf-1", "permission_preset": "read"}],
                "guardrails": {"delete_cloud": "deny", "force_container": "approval", "dangerous_shell": "deny"}
            })),
        )
        .await;
        assert_eq!(sc, StatusCode::OK, "{created}");
        let kid = created["id"].as_str().unwrap().to_owned();
        let tok = created["token"].as_str().unwrap().to_owned();
        assert_eq!(created["ssh_grants_count"], 2);
        assert_eq!(created["cloud_grants_count"], 1);

        // Calling server_exec on readonly host h2 MUST return 403 CLIENT_SCOPE with missing_scope=shell + request_id!
        let (s_ro, h_ro, v_ro) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/tools/server_exec",
            None,
            Some(&tok),
            Some(json!({"host_id": "h2", "command": "uptime", "request_id": "ro-exec"})),
        )
        .await;
        assert_eq!(s_ro, StatusCode::FORBIDDEN, "{v_ro}");
        assert_eq!(v_ro["code"], "CLIENT_SCOPE");
        assert_eq!(v_ro["details"]["missing_scope"], "shell");
        assert_eq!(
            v_ro["request_id"].as_str().unwrap(),
            h_ro.get("x-request-id").unwrap().to_str().unwrap()
        );

        // Seamless handover rotation (grace_seconds = 600): BOTH old token and new token work!
        let (sr, _, rot) = http_json(
            &app,
            Method::POST,
            &format!("/api/v1/access-center/keys/client/{kid}/action"),
            Some(&cookie),
            None,
            Some(json!({"action": "rotate", "version": 1, "grace_seconds": 600})),
        )
        .await;
        assert_eq!(sr, StatusCode::OK, "{rot}");
        let new_tok = rot["token"].as_str().unwrap().to_owned();
        assert_eq!(
            http_json(&app, Method::GET, "/api/v1/client/whoami", None, Some(&tok), None).await.0,
            StatusCode::OK
        );
        assert_eq!(
            http_json(&app, Method::GET, "/api/v1/client/whoami", None, Some(&new_tok), None).await.0,
            StatusCode::OK
        );

        // Downgrading run_mode from unattended -> manual atomically removes ALL SSH & cloud sealed grants!
        let (sd, _, down) = http_json(
            &app,
            Method::PUT,
            &format!("/api/v1/access-center/keys/client/{kid}"),
            Some(&cookie),
            None,
            Some(json!({
                "version": 2,
                "name": "Mixed Role Key",
                "workspace_id": "personal",
                "run_mode": "manual",
                "direct": false,
                "host_ids": ["h1"],
                "host_preset": "readonly",
                "host_roles": {"h1": {"preset": "readonly", "tools": []}},
                "cloud_grants": [{"account_id": "cf-1", "permission_preset": "read"}],
                "guardrails": {"delete_cloud": "deny", "force_container": "approval", "dangerous_shell": "deny"}
            })),
        )
        .await;
        assert_eq!(sd, StatusCode::OK, "{down}");
        assert_eq!(down["ssh_grants_count"], 0);
        assert_eq!(down["cloud_grants_count"], 0);

        // Revoke + delete lifecycle works cleanly
        let (srv, _, _) = http_json(
            &app,
            Method::POST,
            &format!("/api/v1/access-center/keys/client/{kid}/action"),
            Some(&cookie),
            None,
            Some(json!({"action": "revoke"})),
        )
        .await;
        assert_eq!(srv, StatusCode::OK);
        let (s_un, h_un, v_un) =
            http_json(&app, Method::GET, "/api/v1/client/whoami", None, Some(&new_tok), None).await;
        assert_eq!(s_un, StatusCode::UNAUTHORIZED);
        assert_eq!(
            v_un["request_id"].as_str().unwrap(),
            h_un.get("x-request-id").unwrap().to_str().unwrap()
        );

        let (sdel, _, del) = http_json(
            &app,
            Method::POST,
            &format!("/api/v1/access-center/keys/client/{kid}/action"),
            Some(&cookie),
            None,
            Some(json!({"action": "delete"})),
        )
        .await;
        assert_eq!(sdel, StatusCode::OK);
        assert_eq!(del["deleted"], true);

        Ok(())
    }

    #[tokio::test]
    async fn access_center_cloud_rotate_and_one_click_reseal_e2e() -> AppResult<()> {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let db_path = data_dir.join("test-reseal.db");
        let kf = dir.path().join("unattended.key");
        let raw_secret: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(29));
        std::fs::write(&kf, raw_secret).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&kf, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let _guard = unattended::lock_test_key_file(kf.clone()).await;

        let mut cfg = crate::config::Config::from_env();
        cfg.data_dir = data_dir.clone();
        let db = Database::open(&db_path)?;
        let st = AppState::new(cfg.clone(), db.clone());
        st.vault
            .setup(&db, zeroize::Zeroizing::new("passphrase-320".into()))
            .await?;
        let cookie = setup_admin_session(&st).await;
        let app = crate::build_router(st.clone());

        // 1. Seed a Cloudflare cloud account in personal workspace
        let acc_id = Uuid::new_v4().to_string();
        let aad = json!(["opslink-cloud-v1","personal",&acc_id,"default","cloudflare","",[],null]).to_string();
        let initial_enc = st
            .vault
            .encrypt(aad.as_bytes(), r#"{"token":"cf_old_secret_token_value_123456"}"#)
            .await?;
        let acc_ins = acc_id.clone();
        st.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO ws_cloud_accounts(ws,id,name,provider,region,account_id,group_id,extra,encrypted,enabled,status,version) \
                     VALUES('personal',?,'CF Prod','cloudflare','','','default','[]',?,1,'ok',1)",
                    params![acc_ins, initial_enc],
                )?;
                Ok(())
            })
            .await?;

        // 2. Create unattended client key authorized to CF Prod
        let (sc, _, created) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/keys",
            Some(&cookie),
            None,
            Some(json!({
                "name": "Unattended Cloud Bot",
                "workspace_id": "personal",
                "run_mode": "unattended",
                "days": 30,
                "direct": true,
                "host_ids": [],
                "cloud_grants": [{
                    "account_id": acc_id,
                    "permission_preset": "read_write",
                    "allow_read": true,
                    "allow_write": true,
                    "allow_delete": "approval"
                }]
            })),
        )
        .await;
        assert_eq!(sc, StatusCode::OK, "{created}");
        let kid = created["id"].as_str().unwrap().to_owned();
        assert_eq!(created["cloud_grants_count"], 1);

        // 3. Rotate the cloud credential via workspace cloud API
        let (srot, _, rot) = http_json(
            &app,
            Method::POST,
            &format!("/api/v1/workspaces/personal/cloud/{acc_id}"),
            Some(&cookie),
            None,
            Some(json!({
                "action": "rotate",
                "version": 1,
                "account_id": "",
                "credential": {"token": "cf_new_rotated_secret_value_987654"}
            })),
        )
        .await;
        assert_eq!(srot, StatusCode::OK, "{rot}");
        let affected = rot["affected_unattended_keys"].as_array().unwrap();
        assert_eq!(affected.len(), 1);
        assert_eq!(affected[0]["key_id"], kid);

        // Verify trigger cleared the stale sealed grant
        let acc_chk = acc_id.clone();
        let kid_chk = kid.clone();
        let sealed_after_rot: Option<String> = st
            .db
            .with_conn(move |c| {
                Ok(c.query_row(
                    "SELECT sealed FROM access_key_cloud_grants WHERE key_kind='client' AND key_id=? AND account_id=?",
                    params![kid_chk, acc_chk],
                    |r| r.get(0),
                )?)
            })
            .await?;
        assert!(sealed_after_rot.is_none());

        // 4. One-click re-seal via /api/v1/access-center/cloud-reseal
        let (sre, _, resealed) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/cloud-reseal",
            Some(&cookie),
            None,
            Some(json!({
                "owner_ws": "personal",
                "account_id": acc_id
            })),
        )
        .await;
        assert_eq!(sre, StatusCode::OK, "{resealed}");
        assert_eq!(resealed["resealed"], 1);

        // 5. Lock vault and verify unattended decryption opens the NEW rotated token
        st.vault.lock().await;
        let acc_chk2 = acc_id.clone();
        let kid_chk2 = kid.clone();
        let (gen_id, binding, sealed_cipher, cur_enc): (String, String, String, String) = st
            .db
            .with_conn(move |c| {
                Ok(c.query_row(
                    "SELECT g.generation, g.binding, g.sealed, a.encrypted \
                     FROM access_key_cloud_grants g \
                     JOIN ws_cloud_accounts a ON a.ws=g.owner_ws AND a.id=g.account_id \
                     WHERE g.key_kind='client' AND g.key_id=? AND g.account_id=?",
                    params![kid_chk2, acc_chk2],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?)
            })
            .await?;
        let opened = unattended::open_cloud_grant(
            &st,
            "client",
            &kid,
            "personal",
            "personal",
            &acc_id,
            &aad,
            &cur_enc,
            &gen_id,
            &binding,
            &sealed_cipher,
        )
        .await?;
        assert!(opened.contains("cf_new_rotated_secret_value_987654"));

        Ok(())
    }

    fn assert_strict_jsonrpc_envelope(v: &Value, expect_error: bool) {
        let obj = v.as_object().expect("JSON-RPC response must be a JSON object");
        assert_eq!(obj.get("jsonrpc").and_then(Value::as_str), Some("2.0"));
        assert!(
            obj.get("request_id").is_none(),
            "JSON-RPC outer envelope must NOT contain request_id: {v}"
        );
        let allowed: std::collections::HashSet<&str> = if expect_error {
            ["jsonrpc", "id", "error"].into_iter().collect()
        } else {
            ["jsonrpc", "id", "result"].into_iter().collect()
        };
        for key in obj.keys() {
            assert!(
                allowed.contains(key.as_str()),
                "Unrecognized top-level JSON-RPC key `{key}` in {v}"
            );
        }
        if expect_error {
            assert!(obj.get("result").is_none());
            let err = obj
                .get("error")
                .and_then(Value::as_object)
                .expect("JSON-RPC error must be an object");
            assert!(err.get("code").and_then(Value::as_i64).is_some());
            assert!(err.get("message").and_then(Value::as_str).is_some());
            for key in err.keys() {
                assert!(
                    matches!(key.as_str(), "code" | "message" | "data"),
                    "Unrecognized JSON-RPC error key `{key}` in {v}"
                );
            }
        } else {
            assert!(obj.get("error").is_none());
            assert!(obj.get("result").is_some());
        }
    }

    fn assert_strict_mcp_call_tool_result(v: &Value, expect_is_error: bool) {
        assert_strict_jsonrpc_envelope(v, false);
        let res = v["result"]
            .as_object()
            .expect("MCP tools/call result must be a JSON object");
        assert!(
            res.get("request_id").is_none(),
            "MCP CallToolResult must NOT contain top-level request_id: {v}"
        );
        for key in res.keys() {
            assert!(
                matches!(
                    key.as_str(),
                    "content" | "structuredContent" | "isError" | "_meta" | "resultType"
                ),
                "Unrecognized MCP CallToolResult key `{key}` in {v}"
            );
        }
        let content = res
            .get("content")
            .and_then(Value::as_array)
            .expect("MCP CallToolResult.content must be an array");
        assert!(!content.is_empty(), "MCP CallToolResult.content must not be empty");
        assert_eq!(
            res.get("isError").and_then(Value::as_bool).unwrap_or(false),
            expect_is_error
        );
    }

    #[tokio::test]
    async fn mcp_jsonrpc_strict_schema_and_rest_request_id_regression() -> AppResult<()> {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();

        let mut cfg = crate::config::Config::from_env();
        cfg.data_dir = data_dir;
        let db = Database::open_in_memory()?;
        let st = AppState::new(cfg, db.clone());
        st.vault
            .setup(&db, zeroize::Zeroizing::new("passphrase-mcp-strict".into()))
            .await?;
        let cookie = setup_admin_session(&st).await;

        let enc_h1 = st.vault.encrypt(b"host:h1:password", "pw-h1").await?;
        let enc_h2 = st.vault.encrypt(b"host:h2:password", "pw-h2").await?;
        st.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO hosts(id,name,hostname,port,username,auth_type,encrypted_password,tags,notes,created_at,updated_at) \
                     VALUES('h1','prod-1','10.0.0.10',22,'root','password',?,'[\"prod\"]','','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                    [&enc_h1],
                )?;
                c.execute(
                    "INSERT INTO hosts(id,name,hostname,port,username,auth_type,encrypted_password,tags,notes,created_at,updated_at) \
                     VALUES('h2','prod-2','10.0.0.11',22,'root','password',?,'[\"prod\"]','','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                    [&enc_h2],
                )?;
                c.execute(
                    "INSERT INTO known_hosts(hostname,port,algorithm,fingerprint,first_seen_at,last_seen_at) \
                     VALUES('10.0.0.10',22,'ssh-ed25519','SHA256:testfp1','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                    [],
                )?;
                Ok(())
            })
            .await?;

        let app = crate::build_router(st.clone());

        // Create a manual full-access key and a manual read-only key
        let (s_k1, _, v_k1) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/keys",
            Some(&cookie),
            None,
            Some(json!({
                "name": "MCP Full Manual",
                "workspace_id": "personal",
                "run_mode": "manual",
                "expires_days": 7,
                "host_ids": ["h1"],
                "host_preset": "full",
                "host_roles": {"h1": {"preset": "full", "tools": []}},
                "cloud_grants": [],
                "guardrails": {"delete_cloud": "approval", "force_container": "approval", "dangerous_shell": "deny"}
            })),
        )
        .await;
        assert_eq!(s_k1, StatusCode::OK, "{v_k1}");
        let full_tok = v_k1["token"].as_str().unwrap().to_owned();

        let (s_k2, _, v_k2) = http_json(
            &app,
            Method::POST,
            "/api/v1/access-center/keys",
            Some(&cookie),
            None,
            Some(json!({
                "name": "MCP ReadOnly Manual",
                "workspace_id": "personal",
                "run_mode": "manual",
                "expires_days": 7,
                "host_ids": ["h1"],
                "host_preset": "readonly",
                "host_roles": {"h1": {"preset": "readonly", "tools": []}},
                "cloud_grants": [],
                "guardrails": {"delete_cloud": "deny", "force_container": "deny", "dangerous_shell": "deny"}
            })),
        )
        .await;
        assert_eq!(s_k2, StatusCode::OK, "{v_k2}");
        let ro_tok = v_k2["token"].as_str().unwrap().to_owned();

        // 1. Successful tools/list: strict JSON-RPC envelope, tools array intact, X-Request-Id present
        let (s_list, h_list, v_list) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(&full_tok),
            Some(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})),
        )
        .await;
        assert_eq!(s_list, StatusCode::OK, "{v_list}");
        assert!(h_list.get("x-request-id").is_some());
        assert_strict_jsonrpc_envelope(&v_list, false);
        assert!(v_list["result"].get("request_id").is_none());
        assert!(v_list["result"]["tools"].as_array().is_some_and(|a| !a.is_empty()));

        // 2. Successful tools/call (fleet_status): strict CallToolResult, isError=false, no request_id leak
        let (s_ok, h_ok, v_ok) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(&full_tok),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "fleet_status", "arguments": {}}
            })),
        )
        .await;
        assert_eq!(s_ok, StatusCode::OK, "{v_ok}");
        assert!(h_ok.get("x-request-id").is_some());
        assert_strict_mcp_call_tool_result(&v_ok, false);
        assert!(v_ok["result"]["structuredContent"].is_object());

        // 3. tools/call invalid arguments (server_exec missing command/request_id)
        let (s_arg, h_arg, v_arg) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(&full_tok),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "server_exec", "arguments": {"host_id": "h1"}}
            })),
        )
        .await;
        assert_eq!(s_arg, StatusCode::OK, "{v_arg}");
        let x_arg = h_arg.get("x-request-id").unwrap().to_str().unwrap();
        assert_strict_mcp_call_tool_result(&v_arg, true);
        assert_eq!(v_arg["result"]["structuredContent"]["error"]["request_id"], x_arg);
        let arg_text: Value =
            serde_json::from_str(v_arg["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(arg_text["request_id"], x_arg);

        // 4a. tools/call insufficient tool-scope permission (read-only key calling server_exec -> JSON-RPC error -32602)
        let (s_perm, h_perm, v_perm) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(&ro_tok),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "server_exec",
                    "arguments": {"host_id": "h1", "command": "uptime", "request_id": "op-perm-1"}
                }
            })),
        )
        .await;
        assert_eq!(s_perm, StatusCode::BAD_REQUEST, "{v_perm}");
        let x_perm = h_perm.get("x-request-id").unwrap().to_str().unwrap();
        assert_strict_jsonrpc_envelope(&v_perm, true);
        assert_eq!(v_perm["error"]["code"], -32602);
        assert_eq!(v_perm["error"]["data"]["code"], "CLIENT_SCOPE");
        assert_eq!(v_perm["error"]["data"]["request_id"], x_perm);

        // 4b. tools/call insufficient host permission (full key calling unauthorized host -> CallToolResult isError=true)
        let (s_host_perm, h_host_perm, v_host_perm) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(&full_tok),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 41,
                "method": "tools/call",
                "params": {
                    "name": "file_read",
                    "arguments": {"host_id": "h2", "path": "/etc/hostname", "request_id": "op-unauth-1"}
                }
            })),
        )
        .await;
        assert_eq!(s_host_perm, StatusCode::OK, "{v_host_perm}");
        let x_host_perm = h_host_perm.get("x-request-id").unwrap().to_str().unwrap();
        assert_strict_mcp_call_tool_result(&v_host_perm, true);
        assert_eq!(
            v_host_perm["result"]["structuredContent"]["error"]["code"],
            "CLIENT_SCOPE"
        );
        assert_eq!(
            v_host_perm["result"]["structuredContent"]["error"]["request_id"],
            x_host_perm
        );
        let hp_text: Value = serde_json::from_str(
            v_host_perm["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(hp_text["request_id"], x_host_perm);

        // 5. tools/call unknown tool
        let (s_unk, h_unk, v_unk) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(&full_tok),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "no_such_mcp_tool", "arguments": {}}
            })),
        )
        .await;
        let x_unk = h_unk.get("x-request-id").unwrap().to_str().unwrap();
        if v_unk.get("error").is_some() {
            assert_strict_jsonrpc_envelope(&v_unk, true);
            assert_eq!(v_unk["error"]["data"]["request_id"], x_unk);
        } else {
            assert_eq!(s_unk, StatusCode::OK, "{v_unk}");
            assert_strict_mcp_call_tool_result(&v_unk, true);
            assert_eq!(v_unk["result"]["structuredContent"]["error"]["request_id"], x_unk);
            let unk_text: Value =
                serde_json::from_str(v_unk["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(unk_text["request_id"], x_unk);
        }

        // 6. Unknown JSON-RPC method -> strict JSON-RPC error envelope (-32601)
        let (s_meth, h_meth, v_meth) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(&full_tok),
            Some(json!({"jsonrpc": "2.0", "id": 6, "method": "unknown/rpc_method"})),
        )
        .await;
        assert_eq!(s_meth, StatusCode::OK, "{v_meth}");
        let x_meth = h_meth.get("x-request-id").unwrap().to_str().unwrap();
        assert_strict_jsonrpc_envelope(&v_meth, true);
        assert_eq!(v_meth["error"]["code"], -32601);
        assert_eq!(v_meth["error"]["data"]["request_id"], x_meth);

        // 7. Lock vault -> tools/call VAULT_LOCKED via MCP (strict schema, no outer/result request_id)
        st.vault.lock().await;
        let (s_lock, h_lock, v_lock) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/mcp",
            None,
            Some(&full_tok),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "file_read",
                    "arguments": {"host_id": "h1", "path": "/etc/hostname", "request_id": "op-lock-mcp-1"}
                }
            })),
        )
        .await;
        assert_eq!(s_lock, StatusCode::OK, "{v_lock}");
        let x_lock = h_lock.get("x-request-id").unwrap().to_str().unwrap();
        assert_strict_mcp_call_tool_result(&v_lock, true);
        assert_eq!(v_lock["result"]["structuredContent"]["error"]["code"], "VAULT_LOCKED");
        assert_eq!(v_lock["result"]["structuredContent"]["error"]["request_id"], x_lock);
        let lock_text: Value =
            serde_json::from_str(v_lock["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(lock_text["request_id"], x_lock);

        // 8. REST error response still keeps top-level request_id == X-Request-Id
        let (s_rest, h_rest, v_rest) = http_json(
            &app,
            Method::POST,
            "/api/v1/client/tools/file_read",
            None,
            Some(&full_tok),
            Some(json!({"host_id": "h1", "path": "/etc/hostname", "request_id": "op-lock-rest-1"})),
        )
        .await;
        assert_eq!(s_rest, StatusCode::LOCKED, "{v_rest}");
        let x_rest = h_rest.get("x-request-id").unwrap().to_str().unwrap();
        assert_eq!(v_rest["code"], "VAULT_LOCKED");
        assert_eq!(v_rest["request_id"], x_rest);

        Ok(())
    }
}
