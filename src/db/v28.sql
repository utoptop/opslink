-- OpsLink 3.3.1 Compatibility & GitHub App registration invalidation migration.
-- Non-destructive: preserves all existing data, rowids, settings, ai_settings, and project_keys.

CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS ai_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    encrypted_global_proxy_url TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS github_registration(
    id INTEGER PRIMARY KEY CHECK(id=1),
    secret TEXT NOT NULL
);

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

-- Backfill metadata rows for pre-3.3.0 bound GitHub accounts (PAT / OAuth / GitHub App) without overwriting verified data.
INSERT OR IGNORE INTO github_account_meta(account_id, auth_kind, github_login, verified_at, updated_at)
SELECT
    pk.id,
    CASE
        WHEN pk.id LIKE 'app-%' THEN 'github_app'
        WHEN pk.id LIKE 'oauth-%' THEN 'oauth'
        ELSE 'pat'
    END,
    CASE
        WHEN pk.label LIKE 'GitHub App · @%' THEN trim(
            CASE
                WHEN instr(substr(pk.label, 15), ' ') > 0
                    THEN substr(substr(pk.label, 15), 1, instr(substr(pk.label, 15), ' ') - 1)
                ELSE substr(pk.label, 15)
            END
        )
        ELSE ''
    END,
    pk.verified,
    pk.updated
FROM project_keys pk
WHERE pk.kind = 'github';

-- Invalidate sealed unattended GitHub App grants whenever github_registration rotates or is deleted.
CREATE TRIGGER IF NOT EXISTS access_github_app_reg_changed
AFTER UPDATE OF secret ON github_registration
WHEN OLD.secret IS NOT NEW.secret
BEGIN
    UPDATE access_key_github_grants
    SET generation = NULL, epoch = NULL, binding = NULL, sealed = NULL, updated_at = unixepoch()
    WHERE account_id LIKE 'app-%';
END;

CREATE TRIGGER IF NOT EXISTS access_github_app_reg_deleted
AFTER DELETE ON github_registration
BEGIN
    UPDATE access_key_github_grants
    SET generation = NULL, epoch = NULL, binding = NULL, sealed = NULL, updated_at = unixepoch()
    WHERE account_id LIKE 'app-%';
END;
