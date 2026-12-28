-- Keep local credential IDs and existing foreign keys. A legacy account is
-- pinned on successful verification, never by inferring identity from a login.
ALTER TABLE github_account_meta ADD COLUMN github_id INTEGER CHECK(github_id > 0);
ALTER TABLE github_account_meta ADD COLUMN avatar_url TEXT NOT NULL DEFAULT '';
ALTER TABLE github_account_meta ADD COLUMN expires_at INTEGER;
ALTER TABLE github_account_meta ADD COLUMN installation_token_expires_at INTEGER;
ALTER TABLE github_account_meta ADD COLUMN rate_limit_remaining INTEGER;
ALTER TABLE github_account_meta ADD COLUMN rate_limit_limit INTEGER;
ALTER TABLE github_account_meta ADD COLUMN rate_limit_reset INTEGER;
ALTER TABLE github_account_meta ADD COLUMN disabled_at INTEGER;
ALTER TABLE github_account_meta ADD COLUMN verify_generation INTEGER NOT NULL DEFAULT 0;
CREATE INDEX github_account_subject ON github_account_meta(github_id);
CREATE INDEX github_account_installation ON github_account_meta(installation_id, app_id);

-- Multiple credentials can be intentionally scoped to the same GitHub user.
-- An individual local credential must never be rebound to another subject.
CREATE TRIGGER github_account_identity_pinned
BEFORE UPDATE OF github_id, app_id, installation_id, auth_kind ON github_account_meta
WHEN (OLD.github_id IS NOT NULL AND NEW.github_id IS NOT OLD.github_id)
  OR (OLD.installation_id IS NOT NULL AND NEW.installation_id IS NOT OLD.installation_id)
  OR (OLD.app_id IS NOT NULL AND NEW.app_id IS NOT OLD.app_id)
  OR NEW.auth_kind IS NOT OLD.auth_kind
BEGIN
    SELECT RAISE(ABORT, 'GitHub account identity mismatch');
END;

-- Re-enabling never restores an old unattended copy.
CREATE TRIGGER github_account_invalidate_seals
AFTER UPDATE OF disabled_at ON github_account_meta
WHEN NEW.disabled_at IS NOT OLD.disabled_at
BEGIN
    UPDATE access_key_github_grants
    SET generation=NULL, epoch=NULL, binding=NULL, sealed=NULL, updated_at=unixepoch()
    WHERE account_id=OLD.account_id;
END;
