-- OpsLink 3.1.0 Unified Access Center profiles, per-key cloud grants & guardrails.
-- Side tables preserve v25 client_keys/ws_keys rowids for PostgreSQL record sync.
CREATE TABLE access_key_profiles (
    key_kind TEXT NOT NULL CHECK(key_kind IN ('client', 'workspace')),
    key_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL DEFAULT 'personal' REFERENCES ws_spaces(id) ON DELETE CASCADE,
    note TEXT NOT NULL DEFAULT '',
    run_mode TEXT NOT NULL DEFAULT 'manual' CHECK(run_mode IN ('manual', 'unattended')),
    host_preset TEXT NOT NULL DEFAULT 'custom' CHECK(host_preset IN ('readonly', 'standard', 'full', 'custom')),
    host_roles_json TEXT NOT NULL DEFAULT '{}',
    cloud_scope_mode TEXT NOT NULL DEFAULT 'inherit' CHECK(cloud_scope_mode IN ('inherit', 'explicit')),
    guardrails_json TEXT NOT NULL DEFAULT '{"delete_cloud":"approval","force_container":"approval","dangerous_shell":"approval"}',
    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (key_kind, key_id)
);
CREATE INDEX idx_access_profiles_ws ON access_key_profiles(workspace_id, key_kind);

CREATE TABLE access_key_cloud_grants (
    key_kind TEXT NOT NULL CHECK(key_kind IN ('client', 'workspace')),
    key_id TEXT NOT NULL,
    owner_ws TEXT NOT NULL,
    account_id TEXT NOT NULL,
    permission_preset TEXT NOT NULL DEFAULT 'read' CHECK(permission_preset IN ('read', 'read_write', 'delete_approval', 'custom')),
    allow_read INTEGER NOT NULL DEFAULT 1 CHECK(allow_read IN (0, 1)),
    allow_write INTEGER NOT NULL DEFAULT 0 CHECK(allow_write IN (0, 1)),
    allow_delete TEXT NOT NULL DEFAULT 'deny' CHECK(allow_delete IN ('allow', 'approval', 'deny')),
    custom_rules_json TEXT NOT NULL DEFAULT '{}',
    generation TEXT,
    epoch TEXT,
    binding TEXT,
    sealed TEXT,
    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (key_kind, key_id, account_id),
    FOREIGN KEY (owner_ws, account_id) REFERENCES ws_cloud_accounts(ws, id) ON DELETE CASCADE
);
CREATE INDEX idx_access_cloud_grants_account ON access_key_cloud_grants(owner_ws, account_id);

-- Revoke sealed unattended cloud grants whenever the cloud account credential rotates or is disabled.
CREATE TRIGGER access_cloud_grant_account_change
AFTER UPDATE OF encrypted, enabled, expires ON ws_cloud_accounts
WHEN OLD.encrypted IS NOT NEW.encrypted OR NEW.enabled = 0 OR (NEW.expires IS NOT NULL AND NEW.expires <= unixepoch())
BEGIN
    UPDATE access_key_cloud_grants
    SET generation = NULL, epoch = NULL, binding = NULL, sealed = NULL, updated_at = unixepoch()
    WHERE owner_ws = OLD.ws AND account_id = OLD.id;
END;

-- Remove cross-workspace cloud grants when a cross-workspace share is revoked.
CREATE TRIGGER access_cloud_grant_unshare
AFTER DELETE ON ws_cloud_shares
BEGIN
    DELETE FROM access_key_cloud_grants
    WHERE owner_ws = OLD.owner_ws
      AND account_id = OLD.account_id
      AND (key_kind, key_id) IN (
          SELECT key_kind, key_id FROM access_key_profiles WHERE workspace_id = OLD.target_ws
      );
END;

-- Cap cross-workspace cloud grants if a share is downgraded to read-only.
CREATE TRIGGER access_cloud_grant_share_downgrade
AFTER UPDATE OF allow_write ON ws_cloud_shares
WHEN NEW.allow_write = 0 AND OLD.allow_write = 1
BEGIN
    UPDATE access_key_cloud_grants
    SET allow_write = 0,
        allow_delete = 'deny',
        permission_preset = CASE WHEN permission_preset IN ('read_write', 'delete_approval') THEN 'read' ELSE permission_preset END,
        updated_at = unixepoch()
    WHERE owner_ws = NEW.owner_ws
      AND account_id = NEW.account_id
      AND (key_kind, key_id) IN (
          SELECT key_kind, key_id FROM access_key_profiles WHERE workspace_id = NEW.target_ws
      );
END;

-- Clear sealed cloud grants when a client key is revoked or retired.
CREATE TRIGGER access_client_key_revoked
AFTER UPDATE OF revoked, digest ON client_keys
WHEN NEW.revoked IS NOT NULL OR NEW.digest = 'deleted:' || NEW.id
BEGIN
    UPDATE access_key_cloud_grants
    SET generation = NULL, epoch = NULL, binding = NULL, sealed = NULL, updated_at = unixepoch()
    WHERE key_kind = 'client' AND key_id = OLD.id;
END;

CREATE TRIGGER access_client_key_deleted
AFTER DELETE ON client_keys
BEGIN
    DELETE FROM access_key_cloud_grants WHERE key_kind = 'client' AND key_id = OLD.id;
    DELETE FROM access_key_profiles WHERE key_kind = 'client' AND key_id = OLD.id;
END;

-- Clear sealed cloud grants when a workspace key is revoked, disabled, or deleted.
CREATE TRIGGER access_ws_key_revoked
AFTER UPDATE OF revoked, disabled ON ws_keys
WHEN NEW.revoked IS NOT NULL OR NEW.disabled = 1
BEGIN
    UPDATE access_key_cloud_grants
    SET generation = NULL, epoch = NULL, binding = NULL, sealed = NULL, updated_at = unixepoch()
    WHERE key_kind = 'workspace' AND key_id = OLD.id;
END;

CREATE TRIGGER access_ws_key_deleted
AFTER DELETE ON ws_keys
BEGIN
    DELETE FROM access_key_cloud_grants WHERE key_kind = 'workspace' AND key_id = OLD.id;
    DELETE FROM access_key_profiles WHERE key_kind = 'workspace' AND key_id = OLD.id;
END;
