-- Frozen v3.7 upper bound for legacy or directly imported keys. Live scopes,
-- explicit per-host roles, account grants and workspace limits still apply.
CREATE TABLE iam_key_tools (
    key_kind TEXT NOT NULL CHECK(key_kind IN ('client','workspace')),
    key_id TEXT NOT NULL,
    tools TEXT NOT NULL DEFAULT '["container_logs","service_logs","task_logs","job_logs","cloud_accounts_list","cloud_api_call","github_accounts_list","github_repos_list","github_repo_get","github_capabilities","github_operation","github_api_call","hosts_list","fleet_status","host_metrics","metrics_history","incidents_list","containers_list","server_diagnose","compose_list","projects_list","releases_list","jobs_list","terminal_list","terminal_tail","terminal_send","server_exec","container_action","file_read","file_list","compose_action","postgres_action","service_preview","service_deploy","network_probe","request_wait","request_status"]'
        CHECK(json_valid(tools) AND json_type(tools)='array'),
    policy_revision INTEGER NOT NULL DEFAULT 0,
    issuer_id TEXT,
    previous_issuer_id TEXT,
    PRIMARY KEY(key_kind,key_id)
);

INSERT INTO iam_key_tools(key_kind,key_id) SELECT 'client',id FROM client_keys;
CREATE TRIGGER iam_client_tool_ceiling AFTER INSERT ON client_keys BEGIN
    INSERT INTO iam_key_tools(key_kind,key_id) VALUES('client',NEW.id);
END;
CREATE TRIGGER iam_client_tool_cleanup AFTER DELETE ON client_keys BEGIN
    DELETE FROM iam_key_tools WHERE key_kind='client' AND key_id=OLD.id;
END;

INSERT INTO iam_key_tools(key_kind,key_id) SELECT 'workspace',id FROM ws_keys;
CREATE TRIGGER iam_workspace_tool_ceiling AFTER INSERT ON ws_keys BEGIN
    INSERT INTO iam_key_tools(key_kind,key_id) VALUES('workspace',NEW.id);
END;
CREATE TRIGGER iam_workspace_tool_cleanup AFTER DELETE ON ws_keys BEGIN
    DELETE FROM iam_key_tools WHERE key_kind='workspace' AND key_id=OLD.id;
END;

-- Any change of authorized resources also ends the associated OAuth consent.
-- Only queued/pending work is cancelled. Never mislabel in-flight writes.
CREATE TRIGGER iam_consent_policy AFTER UPDATE ON iam_key_tools
WHEN OLD.key_kind='client' AND (OLD.policy_revision<>NEW.policy_revision OR OLD.tools<>NEW.tools)
BEGIN
    UPDATE oauth_auth_codes SET used_at=unixepoch() WHERE key_id=OLD.key_id AND used_at IS NULL;
    UPDATE oauth_tokens SET revoked_at=unixepoch() WHERE key_id=OLD.key_id AND revoked_at IS NULL;
END;
CREATE TRIGGER iam_consent_cancel AFTER UPDATE OF revoked_at ON oauth_tokens
WHEN NEW.revoked_at IS NOT NULL AND OLD.revoked_at IS NULL BEGIN
    UPDATE client_requests SET status='rejected',phase='cancelled',payload='',finished=unixepoch()
    WHERE key_id=OLD.key_id AND (status='pending' OR (status='running' AND phase='queued'))
      AND id IN (SELECT a.task_id FROM client_admissions a JOIN oauth_token_serials s
        ON s.serial=-a.serial WHERE s.token_id=OLD.id);
END;
CREATE TRIGGER iam_suspend_cancel AFTER UPDATE OF disabled ON client_access
WHEN NEW.disabled=1 AND OLD.disabled=0 BEGIN
    DELETE FROM client_previous WHERE key_id=OLD.key_id;
    UPDATE client_requests SET status='rejected',phase='cancelled',payload='',finished=unixepoch()
    WHERE key_id=OLD.key_id AND (status='pending' OR (status='running' AND phase='queued'));
END;
CREATE TRIGGER iam_scopes_changed AFTER UPDATE OF scopes,direct ON client_keys
WHEN OLD.scopes<>NEW.scopes OR OLD.direct<>NEW.direct BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=OLD.id;
END;
CREATE TRIGGER iam_grant_targets_insert AFTER INSERT ON client_targets BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=NEW.key_id;
END;
CREATE TRIGGER iam_grant_targets_delete AFTER DELETE ON client_targets BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=OLD.key_id;
END;
CREATE TRIGGER iam_grant_targets_update AFTER UPDATE OF host_id ON client_targets WHEN (OLD.host_id IS NOT NEW.host_id) BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=OLD.key_id;
END;
CREATE TRIGGER iam_grant_cloud_insert AFTER INSERT ON access_key_cloud_grants WHEN NEW.key_kind='client' BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=NEW.key_id;
END;
CREATE TRIGGER iam_grant_cloud_delete AFTER DELETE ON access_key_cloud_grants WHEN OLD.key_kind='client' BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=OLD.key_id;
END;
CREATE TRIGGER iam_grant_cloud_update AFTER UPDATE OF owner_ws,account_id,allow_read,allow_write,allow_delete ON access_key_cloud_grants WHEN OLD.key_kind='client' AND (OLD.owner_ws IS NOT NEW.owner_ws OR OLD.account_id IS NOT NEW.account_id OR OLD.allow_read IS NOT NEW.allow_read OR OLD.allow_write IS NOT NEW.allow_write OR OLD.allow_delete IS NOT NEW.allow_delete) BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=OLD.key_id;
END;
CREATE TRIGGER iam_grant_github_insert AFTER INSERT ON access_key_github_grants WHEN NEW.key_kind='client' BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=NEW.key_id;
END;
CREATE TRIGGER iam_grant_github_delete AFTER DELETE ON access_key_github_grants WHEN OLD.key_kind='client' BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=OLD.key_id;
END;
CREATE TRIGGER iam_grant_github_update AFTER UPDATE OF account_id,allow_read,allow_write,allow_delete,repo_allowlist_json ON access_key_github_grants WHEN OLD.key_kind='client' AND (OLD.account_id IS NOT NEW.account_id OR OLD.allow_read IS NOT NEW.allow_read OR OLD.allow_write IS NOT NEW.allow_write OR OLD.allow_delete IS NOT NEW.allow_delete OR OLD.repo_allowlist_json IS NOT NEW.repo_allowlist_json) BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=OLD.key_id;
END;
CREATE TRIGGER iam_grant_profile_insert AFTER INSERT ON access_key_profiles WHEN NEW.key_kind='client' BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=NEW.key_id;
END;
CREATE TRIGGER iam_grant_profile_delete AFTER DELETE ON access_key_profiles WHEN OLD.key_kind='client' BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=OLD.key_id;
END;
CREATE TRIGGER iam_grant_profile_update AFTER UPDATE OF workspace_id,host_roles_json,run_mode,cloud_scope_mode,guardrails_json ON access_key_profiles WHEN OLD.key_kind='client' AND (OLD.workspace_id IS NOT NEW.workspace_id OR OLD.host_roles_json IS NOT NEW.host_roles_json OR OLD.run_mode IS NOT NEW.run_mode OR OLD.cloud_scope_mode IS NOT NEW.cloud_scope_mode OR OLD.guardrails_json IS NOT NEW.guardrails_json) BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=OLD.key_id;
END;
CREATE TRIGGER iam_grant_access_insert AFTER INSERT ON client_access BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=NEW.key_id;
END;
CREATE TRIGGER iam_grant_access_delete AFTER DELETE ON client_access BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=OLD.key_id;
END;
CREATE TRIGGER iam_grant_access_update AFTER UPDATE OF host_tags,tools,actions ON client_access WHEN (OLD.host_tags IS NOT NEW.host_tags OR OLD.tools IS NOT NEW.tools OR OLD.actions IS NOT NEW.actions) BEGIN
    UPDATE iam_key_tools SET policy_revision=policy_revision+1
    WHERE key_kind='client' AND key_id=OLD.key_id;
END;
-- If a workspace disappears, a client must not silently fall back to the
-- pre-profile personal defaults and their inherited cloud permissions.
CREATE TRIGGER iam_profile_removed AFTER DELETE ON access_key_profiles
WHEN OLD.key_kind='client' BEGIN
    UPDATE client_keys SET revoked=unixepoch() WHERE id=OLD.key_id AND revoked IS NULL;
END;
-- Legacy keys gain a client_access row on the first policy change.
CREATE TRIGGER iam_suspend_created AFTER INSERT ON client_access
WHEN NEW.disabled=1 BEGIN
    DELETE FROM client_previous WHERE key_id=NEW.key_id;
    UPDATE client_requests SET status='rejected',phase='cancelled',payload='',finished=unixepoch()
    WHERE key_id=NEW.key_id AND (status='pending' OR (status='running' AND phase='queued'));
END;

-- Recover only unambiguous historical issuers. No grant is derived from
-- this mapping. Access Center rotations prior to v32 were absent from the
-- workspace chain, so those credentials need rotation on tenant adoption.
WITH history AS (
    SELECT a.ws,a.resource,a.actor,a.at,
           row_number() OVER (PARTITION BY a.ws,a.resource ORDER BY a.id DESC) AS recency
    FROM ws_audit a JOIN ws_keys k ON k.id=a.resource AND k.ws=a.ws
    WHERE a.action IN ('key.create','key.rotate') AND a.result='ok'
), known AS (
    SELECT h.resource,h.recency,p.id FROM history h JOIN iam_users p ON p.username=h.actor
    WHERE h.recency<=2 AND NOT EXISTS(
        SELECT 1 FROM jobs j WHERE j.status='success' AND j.started>=h.at AND
         ((j.kind='user.delete' AND j.target=h.actor) OR
          (j.kind='user.profile' AND j.actor=h.actor AND j.target!=j.actor)))
      AND NOT EXISTS(
        SELECT 1 FROM audit_logs l WHERE l.category='client_api' AND l.action='workspace_key.rotate'
        AND unixepoch(l.timestamp)>=h.at AND
        CASE WHEN json_valid(l.details_json) THEN json_extract(l.details_json,'$.key_id') END=h.resource)
)
UPDATE iam_key_tools SET
    issuer_id=(SELECT id FROM known WHERE resource=key_id AND recency=1),
    previous_issuer_id=(SELECT id FROM known WHERE resource=key_id AND recency=2)
WHERE key_kind='workspace';

-- Avoid using a username as a credential identifier. Manual clients with
-- missing or ambiguous historical owners are private and inaccessible.
UPDATE oauth_clients SET created_by=coalesce((
    SELECT 'principal:'||p.id FROM iam_users p
    WHERE p.username=oauth_clients.created_by AND NOT EXISTS (
        SELECT 1 FROM jobs j WHERE j.status='success' AND j.started>=oauth_clients.created_at AND
        ((j.kind='user.delete' AND j.target=p.username) OR
         (j.kind='user.profile' AND j.actor=p.username AND j.target!=j.actor)))
), 'unassigned') WHERE registration_source='manual';
UPDATE oauth_auth_codes SET used_at=unixepoch() WHERE used_at IS NULL AND client_id IN
    (SELECT client_id FROM oauth_clients WHERE registration_source='manual' AND created_by='unassigned');
UPDATE oauth_tokens SET revoked_at=unixepoch() WHERE revoked_at IS NULL AND client_id IN
    (SELECT client_id FROM oauth_clients WHERE registration_source='manual' AND created_by='unassigned');

CREATE TRIGGER iam_handover_ended AFTER UPDATE OF previous ON ws_keys
WHEN NEW.previous IS NULL BEGIN
    UPDATE iam_key_tools SET previous_issuer_id=NULL WHERE key_kind='workspace' AND key_id=NEW.id;
END;
-- Direct account state changes are also fail-closed, even if an admin path
-- forgets to call revoke_held. Never cancel a write already in progress.
CREATE TRIGGER iam_issuer_disabled BEFORE UPDATE OF disabled,role ON users
WHEN NEW.disabled=1 OR NEW.role<>OLD.role BEGIN
    UPDATE ws_keys SET revoked=unixepoch(),disabled=1,previous=NULL,overlap_until=NULL,version=version+1
    WHERE revoked IS NULL AND id IN (
        SELECT t.key_id FROM iam_key_tools t JOIN iam_users p ON p.id=t.issuer_id
        WHERE t.key_kind='workspace' AND p.username=OLD.username);
    UPDATE ws_keys SET previous=NULL,overlap_until=NULL,version=version+1
    WHERE previous IS NOT NULL AND id IN (
        SELECT t.key_id FROM iam_key_tools t JOIN iam_users p ON p.id=t.previous_issuer_id
        WHERE t.key_kind='workspace' AND p.username=OLD.username);
END;
-- A removed membership must not turn back into an active delegation when
-- the same person is later invited again. Other workspaces remain intact.
CREATE TRIGGER iam_client_membership_lost AFTER UPDATE OF disabled,role,group_ids ON ws_members
WHEN NEW.disabled=1 OR NEW.role NOT IN ('owner','admin') OR NEW.group_ids!='[]' BEGIN
    UPDATE client_keys SET revoked=unixepoch() WHERE owner=OLD.username AND revoked IS NULL
      AND id IN (SELECT key_id FROM access_key_profiles WHERE key_kind='client' AND workspace_id=OLD.ws);
END;
CREATE TRIGGER iam_client_membership_removed AFTER DELETE ON ws_members BEGIN
    UPDATE client_keys SET revoked=unixepoch() WHERE owner=OLD.username AND revoked IS NULL
      AND id IN (SELECT key_id FROM access_key_profiles WHERE key_kind='client' AND workspace_id=OLD.ws);
END;
CREATE TRIGGER iam_client_org_disabled AFTER UPDATE OF disabled ON iam_members
WHEN NEW.disabled=1 BEGIN
    UPDATE client_keys SET revoked=unixepoch() WHERE revoked IS NULL
      AND owner=(SELECT username FROM iam_users WHERE id=NEW.user_id)
      AND id IN (SELECT p.key_id FROM access_key_profiles p JOIN iam_spaces s ON p.workspace_id=s.ws
                  WHERE p.key_kind='client' AND s.org=NEW.org);
END;
CREATE TRIGGER iam_client_cancel_queued AFTER UPDATE OF revoked ON client_keys
WHEN NEW.revoked IS NOT NULL AND OLD.revoked IS NULL BEGIN
    UPDATE client_requests SET status='rejected',phase='cancelled',payload='',finished=unixepoch()
    WHERE key_id=NEW.id AND (status='pending' OR (status='running' AND phase='queued'));
END;
CREATE TRIGGER iam_client_registration_removed BEFORE DELETE ON oauth_clients BEGIN
    UPDATE oauth_tokens SET revoked_at=unixepoch() WHERE client_id=OLD.client_id AND revoked_at IS NULL;
END;
