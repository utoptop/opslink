-- Keep the admission id stable across database snapshots. Negative serials in
-- client_admissions refer to OAuth tokens, ordinary API key serials start at 0.
CREATE TABLE oauth_token_serials (
    serial INTEGER PRIMARY KEY AUTOINCREMENT,
    token_id TEXT NOT NULL UNIQUE REFERENCES oauth_tokens(id) ON DELETE CASCADE
);
CREATE TRIGGER oauth_token_admission AFTER INSERT ON oauth_tokens
BEGIN
    INSERT INTO oauth_token_serials(token_id) VALUES(NEW.id);
END;
-- Older grants were not bound to the consent-time policy. Require one fresh
-- consent without deleting registered clients, backing keys, or audit history.
UPDATE oauth_tokens SET revoked_at=unixepoch() WHERE revoked_at IS NULL;
UPDATE oauth_auth_codes SET used_at=unixepoch() WHERE used_at IS NULL;

-- A change of policy or credential must never silently expand a live grant.
CREATE TRIGGER oauth_policy_changed AFTER UPDATE OF generation,owner,digest,revoked ON client_keys
WHEN NEW.generation<>OLD.generation OR NEW.owner<>OLD.owner
  OR NEW.digest<>OLD.digest OR NEW.revoked IS NOT NULL
BEGIN
    UPDATE oauth_auth_codes SET used_at=unixepoch()
        WHERE key_id=NEW.id AND used_at IS NULL;
    UPDATE oauth_tokens SET revoked_at=unixepoch()
        WHERE key_id=NEW.id AND revoked_at IS NULL;
END;
CREATE INDEX oauth_tokens_code ON oauth_tokens(code_hash);
CREATE INDEX oauth_codes_key ON oauth_auth_codes(key_id);

-- A temporary disable must not revive bearer tokens when the key or its
-- owner is re-enabled. Access Center can disable without changing generation.
CREATE TRIGGER oauth_access_disabled AFTER UPDATE OF disabled ON client_access
WHEN NEW.disabled=1 AND OLD.disabled=0
BEGIN
    UPDATE oauth_auth_codes SET used_at=unixepoch()
        WHERE key_id=NEW.key_id AND used_at IS NULL;
    UPDATE oauth_tokens SET revoked_at=unixepoch()
        WHERE key_id=NEW.key_id AND revoked_at IS NULL;
END;
CREATE TRIGGER oauth_access_created_disabled AFTER INSERT ON client_access
WHEN NEW.disabled=1
BEGIN
    UPDATE oauth_auth_codes SET used_at=unixepoch()
        WHERE key_id=NEW.key_id AND used_at IS NULL;
    UPDATE oauth_tokens SET revoked_at=unixepoch()
        WHERE key_id=NEW.key_id AND revoked_at IS NULL;
END;
CREATE TRIGGER oauth_admin_disabled AFTER UPDATE OF role,disabled ON users
WHEN NEW.disabled=1 OR NEW.role<>'admin'
BEGIN
    UPDATE oauth_auth_codes SET used_at=unixepoch()
        WHERE created_by=NEW.username AND used_at IS NULL;
    UPDATE oauth_tokens SET revoked_at=unixepoch()
        WHERE owner=NEW.username AND revoked_at IS NULL;
END;
