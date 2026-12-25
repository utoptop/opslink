-- OpsLink 3.3.0 Unified GitHub account metadata & per-key GitHub API grants with unattended sealing.
-- Reuses project_keys (kind='github') without altering existing rowids for PostgreSQL sync.
CREATE TABLE IF NOT EXISTS github_account_meta (
    account_id TEXT PRIMARY KEY REFERENCES project_keys(id) ON DELETE CASCADE,
    auth_kind TEXT NOT NULL DEFAULT 'pat' CHECK(auth_kind IN ('pat', 'oauth', 'github_app')),
    github_login TEXT NOT NULL DEFAULT '',
    account_type TEXT NOT NULL DEFAULT '',
    scopes_json TEXT NOT NULL DEFAULT '[]',
    permissions_json TEXT NOT NULL DEFAULT '{}',
    private_repos_access INTEGER NOT NULL DEFAULT 0 CHECK(private_repos_access IN (0, 1)),
    orgs_json TEXT NOT NULL DEFAULT '[]',
    installation_id INTEGER,
    app_id TEXT,
    repository_selection TEXT NOT NULL DEFAULT '',
    last_error TEXT,
    verified_at INTEGER,
    updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS access_key_github_grants (
    key_kind TEXT NOT NULL CHECK(key_kind IN ('client', 'workspace')),
    key_id TEXT NOT NULL,
    account_id TEXT NOT NULL REFERENCES project_keys(id) ON DELETE CASCADE,
    permission_preset TEXT NOT NULL DEFAULT 'read' CHECK(permission_preset IN ('read', 'read_write', 'delete_approval', 'custom')),
    allow_read INTEGER NOT NULL DEFAULT 1 CHECK(allow_read IN (0, 1)),
    allow_write INTEGER NOT NULL DEFAULT 0 CHECK(allow_write IN (0, 1)),
    allow_delete TEXT NOT NULL DEFAULT 'deny' CHECK(allow_delete IN ('allow', 'approval', 'deny')),
    repo_allowlist_json TEXT NOT NULL DEFAULT '[]',
    generation TEXT,
    epoch TEXT,
    binding TEXT,
    sealed TEXT,
    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (key_kind, key_id, account_id)
);
CREATE INDEX IF NOT EXISTS idx_access_github_grants_account ON access_key_github_grants(account_id);

-- Invalidate sealed unattended GitHub grants whenever the underlying project_keys credential rotates.
CREATE TRIGGER IF NOT EXISTS access_github_grant_key_rotate
AFTER UPDATE OF ciphertext ON project_keys
WHEN OLD.ciphertext IS NOT NEW.ciphertext
BEGIN
    UPDATE access_key_github_grants
    SET generation = NULL, epoch = NULL, binding = NULL, sealed = NULL, updated_at = unixepoch()
    WHERE account_id = OLD.id;
END;

-- Invalidate sealed GitHub grants when a client key is revoked or retired.
CREATE TRIGGER IF NOT EXISTS access_github_client_key_revoked
AFTER UPDATE OF revoked, digest ON client_keys
WHEN NEW.revoked IS NOT NULL OR NEW.digest = 'deleted:' || NEW.id
BEGIN
    UPDATE access_key_github_grants
    SET generation = NULL, epoch = NULL, binding = NULL, sealed = NULL, updated_at = unixepoch()
    WHERE key_kind = 'client' AND key_id = OLD.id;
END;

CREATE TRIGGER IF NOT EXISTS access_github_client_key_deleted
AFTER DELETE ON client_keys
BEGIN
    DELETE FROM access_key_github_grants WHERE key_kind = 'client' AND key_id = OLD.id;
END;

-- Invalidate sealed GitHub grants when a workspace key is revoked, disabled, or deleted.
CREATE TRIGGER IF NOT EXISTS access_github_ws_key_revoked
AFTER UPDATE OF revoked, disabled ON ws_keys
WHEN NEW.revoked IS NOT NULL OR NEW.disabled = 1
BEGIN
    UPDATE access_key_github_grants
    SET generation = NULL, epoch = NULL, binding = NULL, sealed = NULL, updated_at = unixepoch()
    WHERE key_kind = 'workspace' AND key_id = OLD.id;
END;

CREATE TRIGGER IF NOT EXISTS access_github_ws_key_deleted
AFTER DELETE ON ws_keys
BEGIN
    DELETE FROM access_key_github_grants WHERE key_kind = 'workspace' AND key_id = OLD.id;
END;
