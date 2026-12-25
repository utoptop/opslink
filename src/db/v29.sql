-- OpsLink 3.4.0: Standard MCP OAuth 2.1 (RFC 9728 / 8414 / 7591 / 8707 / PKCE) & Panel Outbound Proxy.
-- Non-destructive migration: preserves all existing tables, keys, and rowids.

CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL,
    client_secret_hash TEXT,
    redirect_uris_json TEXT NOT NULL DEFAULT '[]',
    grant_types_json TEXT NOT NULL DEFAULT '["authorization_code","refresh_token"]',
    response_types_json TEXT NOT NULL DEFAULT '["code"]',
    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none'
        CHECK (token_endpoint_auth_method IN ('none', 'client_secret_post', 'client_secret_basic')),
    registration_source TEXT NOT NULL DEFAULT 'dcr'
        CHECK (registration_source IN ('dcr', 'manual', 'cimd')),
    client_uri TEXT NOT NULL DEFAULT '',
    logo_uri TEXT NOT NULL DEFAULT '',
    scope TEXT NOT NULL DEFAULT 'mcp:tools',
    created_by TEXT,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    last_used_at INTEGER
);

CREATE TABLE IF NOT EXISTS oauth_auth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    key_id TEXT NOT NULL REFERENCES client_keys(id) ON DELETE CASCADE,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL DEFAULT '',
    code_challenge_method TEXT NOT NULL DEFAULT 'S256',
    scope TEXT NOT NULL DEFAULT 'mcp:tools',
    resource TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    used_at INTEGER,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_expires ON oauth_auth_codes(expires_at);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    id TEXT PRIMARY KEY,
    access_token_hash TEXT NOT NULL UNIQUE,
    refresh_token_hash TEXT UNIQUE,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    key_id TEXT NOT NULL REFERENCES client_keys(id) ON DELETE CASCADE,
    owner TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'mcp:tools',
    resource TEXT NOT NULL DEFAULT '',
    code_hash TEXT,
    access_expires_at INTEGER NOT NULL,
    refresh_expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    last_used_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_key ON oauth_tokens(key_id);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_client ON oauth_tokens(client_id);

-- Automatically revoke all active OAuth tokens if the backing Access Key is revoked.
CREATE TRIGGER IF NOT EXISTS oauth_tokens_revoke_on_key_revoke
AFTER UPDATE OF revoked ON client_keys
WHEN NEW.revoked IS NOT NULL AND OLD.revoked IS NULL
BEGIN
    UPDATE oauth_tokens
    SET revoked_at = COALESCE(revoked_at, unixepoch())
    WHERE key_id = NEW.id AND revoked_at IS NULL;
END;

CREATE TABLE IF NOT EXISTS panel_proxy_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    mode TEXT NOT NULL DEFAULT 'env' CHECK (mode IN ('direct', 'custom', 'env')),
    proxy_url_cipher TEXT,
    no_proxy TEXT NOT NULL DEFAULT 'localhost,127.0.0.1,::1',
    apply_to_json TEXT NOT NULL DEFAULT '{"github":true,"cloud":true,"sso_auth":true,"notifications":true,"ai_fallback":true,"mcp_external":true}',
    updated_at TEXT NOT NULL
);
