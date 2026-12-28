//! One consent boundary for registration, approval, exchange, refresh and
//! queued work. "mcp:tools" delegates the approved key policy. Additional
//! scope names are a ceiling, never additive permissions.
use super::*;
use crate::api::client_api::{audit_with_details, catalog};

pub(super) fn scopes(raw: &str) -> AppResult<String> {
    if raw.is_empty() || raw.len() > 512 || raw.chars().any(char::is_control) {
        return Err(bad("Invalid OAuth scope"));
    }
    let mut out = Vec::new();
    for item in raw.split(' ').filter(|s| !s.is_empty()) {
        if item != "mcp:tools" && !SCOPES.contains(&item) {
            return Err(bad("Unknown OAuth scope"));
        }
        if !out.contains(&item) {
            out.push(item);
        }
    }
    if out.is_empty() {
        return Err(bad("Missing OAuth scope"));
    }
    Ok(out.join(" "))
}

fn permits(scope: &str, name: &str) -> bool {
    scope == "mcp:tools" || scope.split(' ').any(|s| s == name)
}

pub(super) fn requested(registered: &str, raw: &str) -> AppResult<String> {
    let registered = scopes(registered)?;
    let requested = if raw.is_empty() {
        return Ok(registered);
    } else {
        scopes(raw)?
    };
    if registered != "mcp:tools"
        && (requested == "mcp:tools" || requested.split(' ').any(|s| !permits(&registered, s)))
    {
        return Err(bad("Scope exceeds the registered grant"));
    }
    Ok(requested)
}

pub(super) fn resource(raw: &str, origin: &str) -> AppResult<String> {
    let base = origin.trim_end_matches('/');
    let value = raw.trim().trim_end_matches('/');
    if raw.is_empty() || value == base || value == format!("{base}/mcp") {
        Ok(format!("{base}/mcp"))
    } else if value == format!("{base}/api/v1/client/mcp") {
        Ok(value.to_owned())
    } else {
        Err(bad("Invalid OAuth resource indicator"))
    }
}

pub(super) fn matches_resource(stored: &str, raw: &str, origin: &str) -> bool {
    !stored.is_empty()
        && resource(stored, origin).is_ok_and(|r| r == stored)
        && (raw.is_empty() || resource(raw, origin).is_ok_and(|r| r == stored))
}

pub(super) fn tools(scope: &str, role: &access_center::HostRoleConfig) -> Vec<String> {
    let mut tools = access_center::host_role_tools(role);
    tools.retain(|name| {
        name == "hosts_list" || permits(scope, catalog::required_scope_for_tool(name))
    });
    if tools.len() == 1 && tools[0] == "hosts_list" && !permits(scope, "monitor") {
        tools.clear();
    }
    tools
}

pub(super) fn prepare_key(
    req: &mut access_center::SaveAccessKeyRequest,
    scope: &str,
) -> AppResult<()> {
    if !req.host_tags.is_empty()
        || !req.confirm_fingerprints.is_empty()
        || !req.workspace_group_ids.is_empty()
        || !req.workspace_permissions.is_empty()
        || req.host_roles.keys().any(|id| !req.host_ids.contains(id))
        || req.host_ids.iter().any(|h| h.is_empty())
        || req
            .host_ids
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != req.host_ids.len()
    {
        return Err(bad(
            "OAuth requires explicit resources in the selected workspace",
        ));
    }
    // The consent dialog has no direct execution option. A missing field on
    // older clients must not opt an administrator into unattended writes.
    req.direct = false;
    req.validate_oauth_grants()?;
    for hid in &req.host_ids {
        let role =
            req.host_roles
                .entry(hid.clone())
                .or_insert_with(|| access_center::HostRoleConfig {
                    preset: if req.host_preset == "custom" {
                        "readonly".into()
                    } else {
                        req.host_preset.clone()
                    },
                    tools: Vec::new(),
                });
        if !matches!(
            role.preset.as_str(),
            "readonly" | "standard" | "full" | "custom"
        ) {
            return Err(bad("Unknown OAuth host preset"));
        }
        if role.preset == "custom"
            && role
                .tools
                .iter()
                .any(|t| !access_center::PRESET_FULL_TOOLS.contains(&t.as_str()))
        {
            return Err(bad("Unknown OAuth host tool"));
        }
        let allowed = tools(scope, role);
        if role.preset != "custom" && !role.tools.is_empty() && role.tools != allowed {
            return Err(bad("Host preset and consented tools disagree"));
        }
        if allowed.is_empty() {
            return Err(bad("No host tools match the requested OAuth scope"));
        }
        if allowed != access_center::host_role_tools(role) {
            role.preset = "custom".into();
            role.tools = allowed;
        }
    }
    if req.host_roles.values().any(|r| r.preset == "custom") {
        req.host_preset = "custom".into();
    }
    Ok(())
}

fn constrain(key: &mut Key, scope: &str) -> AppResult<()> {
    let scope = scopes(scope).map_err(|_| unauthorized())?;
    key.scopes.retain(|s| permits(&scope, s));
    if key.scopes.is_empty() {
        return Err(unauthorized());
    }
    // A temporary console boost must never bypass OAuth approval.
    key.turbo_until = None;
    key.turbo_epoch = None;
    if catalog::effective_tools(key).is_empty() {
        return Err(unauthorized());
    }
    Ok(())
}

// The consent screen should show only tools usable under the requested OAuth
// scope. Reconstruct the same policy used at approval and at token admission.
pub(super) fn preview(
    c: &Connection,
    id: &str,
    scope: &str,
    owner: &str,
    version: i64,
) -> AppResult<Key> {
    let mut key = active(c, id)?;
    if key.owner != owner || key.access.version != version {
        return Err(unauthorized());
    }
    verify_resources(c, &key)?;
    constrain(&mut key, scope)?;
    Ok(key)
}

/// Private registrations are owned by an immutable IAM identity. Public
/// DCR/CIMD registrations have no owner and always require separate consent.
pub(super) fn verify_owner(c: &Connection, client: &str, owner: &str) -> AppResult<()> {
    let ok = c
        .prepare_cached(
            "SELECT 1 FROM oauth_clients o JOIN iam_users p ON p.username=?2
        JOIN users u ON p.username=u.username AND u.role='admin' AND u.disabled=0
        WHERE o.client_id=?1 AND NOT EXISTS(SELECT 1 FROM ws_subaccounts WHERE username=p.username)
        AND ((o.registration_source!='manual' AND o.created_by IS NULL)
             OR (o.registration_source='manual' AND o.created_by='principal:'||p.id))",
        )?
        .exists(params![client, owner])?;
    if !ok {
        return Err(unauthorized());
    }
    Ok(())
}

pub(crate) struct Authorization {
    pub(super) client_id: String,
    pub(super) code_hash: String,
    pub(super) redirect: String,
    pub(super) challenge: String,
    pub(super) resource: String,
    pub(super) scope: String,
    pub(super) owner: String,
    pub(super) admin_session: String,
    pub(super) admin_epoch: String,
    pub(super) version: Option<i64>,
}

impl Authorization {
    pub(in crate::api::client_api) fn limit_new_scopes(
        &self,
        scopes: &mut Vec<String>,
    ) -> AppResult<()> {
        // Host discovery is intrinsic to a host role. Access Center normally
        // adds monitor for hosts_list, even for a shell-only custom role.
        if !permits(&self.scope, "monitor") {
            scopes.retain(|s| s != "monitor");
        }
        if scopes.is_empty() || scopes.iter().any(|s| !permits(&self.scope, s)) {
            return Err(bad("Selected permissions exceed the requested OAuth scope"));
        }
        Ok(())
    }

    pub(in crate::api::client_api) fn save(&self, c: &Connection, kid: &str) -> AppResult<()> {
        verify_owner(c, &self.client_id, &self.owner)?;
        if !c.query_row(
            "SELECT EXISTS(SELECT 1 FROM identities i JOIN sessions s ON s.token_hash=i.token
             JOIN users u ON u.username=i.username AND u.role='admin' AND u.disabled=0
             JOIN oauth_clients o ON o.client_id=?1
             WHERE i.token=?2 AND i.username=?3 AND i.grant_epoch=?4 AND unixepoch(s.expires_at)>unixepoch()
               AND NOT EXISTS (SELECT 1 FROM ws_subaccounts WHERE username=i.username)
               AND EXISTS (SELECT 1 FROM json_each(o.redirect_uris_json) WHERE value=?5))",
            params![self.client_id,self.admin_session,self.owner,self.admin_epoch,self.redirect],
            |r| r.get::<_,bool>(0),
        )? { return Err(unauthorized()); }
        let mut key = active(c, kid)?;
        if key.owner != self.owner || key.access.version != self.version.unwrap_or(1) {
            return Err(super::super::stale());
        }
        verify_resources(c, &key)?;
        constrain(&mut key, &self.scope).map_err(|_| bad("Key has no requested permissions"))?;
        let scope = self
            .scope
            .split(' ')
            .filter(|s| *s == "mcp:tools" || key.allows(s))
            .collect::<Vec<_>>()
            .join(" ");
        let now = chrono::Utc::now().timestamp();
        c.execute("DELETE FROM oauth_auth_codes WHERE expires_at<=?1", [now])?;
        c.execute(
            "INSERT INTO oauth_auth_codes(code_hash,client_id,key_id,redirect_uri,code_challenge,code_challenge_method,scope,resource,created_by,expires_at,created_at)
             VALUES(?1,?2,?3,?4,?5,'S256',?6,?7,?8,?9,?10)",
            params![self.code_hash, self.client_id, kid, self.redirect, self.challenge, scope, self.resource, self.owner, now + AUTH_CODE_TTL_SECS, now],
        )?;
        audit_with_details(
            c,
            kid,
            &self.owner,
            "oauth_authorize",
            None,
            "ok",
            json!({"client_id":self.client_id, "resource":self.resource, "scope":scope,
                "workspace_id": key.profile.workspace_id, "generation":key.generation,
                "scopes":key.scopes, "host_ids":key.hosts, "tools":catalog::effective_tools(&key)}),
        )
    }
}

fn verify_resources(c: &Connection, key: &Key) -> AppResult<()> {
    let ws = &key.profile.workspace_id;
    access_center::verify_admin_workspace_manage(c, &key.owner, ws)?;
    if !key.access.host_tags.is_empty()
        || (key.profile.cloud_scope_mode != "explicit"
            && key.scopes.iter().any(|s| super::super::is_cloud_scope(s)))
    {
        return Err(bad("Select a key with explicit, workspace-local resources"));
    }
    for hid in &key.hosts {
        access_center::verify_runtime_host_workspace(c, ws, hid)?;
    }
    if key.scopes.iter().any(|s| super::super::is_github_scope(s)) {
        let mut grants=c.prepare("SELECT account_id,allow_write,allow_delete FROM access_key_github_grants WHERE key_kind='client' AND key_id=?")?;
        let mut rows = grants.query([&key.id])?;
        let mut found = false;
        while let Some(row) = rows.next()? {
            found = true;
            crate::api::workspaces::integrations::require_key_github_binding(
                c,
                "client",
                &key.id,
                &row.get::<_, String>(0)?,
                row.get(1)?,
                row.get::<_, String>(2)? != "deny",
            )?;
        }
        if !found {
            return Err(unauthorized());
        }
    }
    if key.scopes.iter().any(|s| super::super::is_cloud_scope(s)) {
        let mut grants=c.prepare("SELECT account_id,allow_write,owner_ws FROM access_key_cloud_grants WHERE key_kind='client' AND key_id=?")?;
        let mut rows = grants.query([&key.id])?;
        let mut found = false;
        while let Some(row) = rows.next()? {
            found = true;
            let id: String = row.get(0)?;
            let acct = crate::api::workspaces::load_account_for_sealing(c, ws, &id)?;
            if ws == "personal"
                && acct.owner_ws == "personal"
                && !crate::api::workspaces::integrations::cloud_owner(c, &id, &key.owner)?
            {
                return Err(unauthorized());
            }
            if acct.owner_ws != row.get::<_, String>(2)?
                || (row.get::<_, bool>(1)? && acct.shared_allow_write == Some(false))
            {
                return Err(unauthorized());
            }
        }
        if !found {
            return Err(unauthorized());
        }
    }
    Ok(())
}

/// Re-run the same check at admission and at every existing policy recheck.
/// The admission serial references this individual access token, not an API
/// key generation that could still be usable after token revocation.
pub(in crate::api::client_api) fn recheck(
    c: &Connection,
    key: &mut Key,
    serial: i64,
) -> AppResult<()> {
    let (token, client, scope): (String,String,String) = c.query_row(
        "SELECT t.id,t.client_id,t.scope FROM oauth_token_serials s JOIN oauth_tokens t ON t.id=s.token_id
         WHERE s.serial=?1 AND t.key_id=?2 AND t.owner=?3 AND t.revoked_at IS NULL AND t.access_expires_at>unixepoch()",
        params![serial.checked_neg().ok_or_else(unauthorized)?,key.id,key.owner],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))
    ).optional()?.ok_or_else(unauthorized)?;
    verify_owner(c, &client, &key.owner)?;
    verify_resources(c, key).map_err(|_| unauthorized())?;
    constrain(key, &scope)?;
    key.oauth_client_id = Some(client);
    key.oauth_token_id = Some(token);
    key.serial = serial;
    Ok(())
}

pub(super) fn lifetime(
    c: &Connection,
    id: &str,
    owner: &str,
    scope: &str,
    raw: &str,
) -> AppResult<(String, i64)> {
    let mut k = active(c, id)?;
    if k.owner != owner {
        return Err(unauthorized());
    }
    verify_resources(c, &k)?;
    let scope = requested(scope, raw)?;
    if scope != "mcp:tools" && scope.split(' ').any(|s| s != "mcp:tools" && !k.allows(s)) {
        return Err(unauthorized());
    }
    let expires = c.query_row("SELECT expires FROM client_keys WHERE id=?", [id], |r| {
        r.get(0)
    })?;
    constrain(&mut k, &scope)?;
    Ok((scope, expires))
}
