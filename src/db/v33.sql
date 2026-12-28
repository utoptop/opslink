-- Keep v16 registration ciphertext byte-for-byte: its digest is part of
-- existing unattended grants. The v2 registry is keyed by upstream App ID.
CREATE TABLE github_apps(
    app_id TEXT PRIMARY KEY NOT NULL CHECK(length(app_id) BETWEEN 1 AND 19 AND app_id NOT GLOB '*[^0-9]*' AND app_id NOT LIKE '0%'),
    client_id TEXT NOT NULL UNIQUE,
    slug TEXT NOT NULL,
    creator TEXT REFERENCES users(username) ON UPDATE CASCADE ON DELETE SET NULL,
    visibility TEXT NOT NULL CHECK(visibility IN ('private','public')),
    permissions TEXT NOT NULL CHECK(json_valid(permissions)),
    secret TEXT NOT NULL,
    webhook_cipher TEXT,
    webhook_fingerprint TEXT UNIQUE,
    webhook_configured INTEGER NOT NULL DEFAULT 0 CHECK(webhook_configured IN (0,1)),
    version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
    updated INTEGER NOT NULL DEFAULT (unixepoch()),
    CHECK((webhook_cipher IS NOT NULL)=webhook_configured AND (webhook_fingerprint IS NOT NULL)=webhook_configured)
);
CREATE INDEX github_apps_owner ON github_apps(creator,app_id);
CREATE TABLE IF NOT EXISTS github_registration_flows(digest TEXT PRIMARY KEY,session TEXT NOT NULL UNIQUE REFERENCES sessions(token_hash) ON DELETE CASCADE,expires INTEGER NOT NULL);
ALTER TABLE github_registration_flows ADD COLUMN public INTEGER NOT NULL DEFAULT 0 CHECK(public IN (0,1));

-- Installation identity is immutable in v31. Prevent new aliases without
-- rewriting or dropping older duplicate metadata during migration.
CREATE TRIGGER github_one_install BEFORE INSERT ON github_account_meta
WHEN NEW.auth_kind='github_app' AND EXISTS(
    SELECT 1 FROM github_account_meta WHERE app_id=NEW.app_id AND installation_id=NEW.installation_id
    AND account_id<>NEW.account_id)
BEGIN
    SELECT RAISE(ABORT,'GitHub installation already linked');
END;
CREATE TRIGGER github_one_install_update BEFORE UPDATE OF app_id,installation_id ON github_account_meta
WHEN NEW.auth_kind='github_app' AND (OLD.app_id IS NOT NEW.app_id OR OLD.installation_id IS NOT NEW.installation_id)
AND EXISTS(SELECT 1 FROM github_account_meta WHERE app_id=NEW.app_id AND installation_id=NEW.installation_id
    AND account_id<>NEW.account_id)
BEGIN
    SELECT RAISE(ABORT,'GitHub installation already linked');
END;

-- Rotation invalidates exactly this App's outstanding work and envelopes.
-- Permission changes require an explicit re-verification of each installation.
CREATE TRIGGER github_app_rotated AFTER UPDATE OF secret,permissions ON github_apps
WHEN OLD.secret IS NOT NEW.secret OR OLD.permissions IS NOT NEW.permissions BEGIN
    UPDATE github_account_meta SET verify_generation=verify_generation+1,updated_at=unixepoch(),
        disabled_at=CASE WHEN OLD.permissions IS NOT NEW.permissions THEN coalesce(disabled_at,unixepoch()) ELSE disabled_at END
        WHERE app_id=NEW.app_id AND auth_kind='github_app';
    UPDATE project_keys SET version=version+1,updated=unixepoch()
        WHERE id IN (SELECT account_id FROM github_account_meta WHERE app_id=NEW.app_id AND auth_kind='github_app');
    UPDATE access_key_github_grants SET generation=NULL,epoch=NULL,binding=NULL,sealed=NULL,updated_at=unixepoch()
        WHERE account_id IN (SELECT account_id FROM github_account_meta WHERE app_id=NEW.app_id AND auth_kind='github_app');
    DELETE FROM access_key_github_grants WHERE OLD.permissions IS NOT NEW.permissions
        AND account_id IN (SELECT account_id FROM github_account_meta WHERE app_id=NEW.app_id AND auth_kind='github_app');
END;
-- v28 predates per-App registration. Do not revoke a different App's grants.
DROP TRIGGER IF EXISTS access_github_app_reg_changed;
DROP TRIGGER IF EXISTS access_github_app_reg_deleted;
CREATE TRIGGER access_github_app_reg_changed AFTER UPDATE OF secret ON github_registration
WHEN OLD.secret IS NOT NEW.secret BEGIN
    UPDATE access_key_github_grants SET generation=NULL,epoch=NULL,binding=NULL,sealed=NULL,updated_at=unixepoch()
    WHERE account_id LIKE 'app-%' AND account_id NOT IN
        (SELECT m.account_id FROM github_account_meta m JOIN github_apps a ON a.app_id=m.app_id);
END;
CREATE TRIGGER access_github_app_reg_deleted AFTER DELETE ON github_registration BEGIN
    UPDATE access_key_github_grants SET generation=NULL,epoch=NULL,binding=NULL,sealed=NULL,updated_at=unixepoch()
    WHERE account_id LIKE 'app-%' AND account_id NOT IN
        (SELECT m.account_id FROM github_account_meta m JOIN github_apps a ON a.app_id=m.app_id);
END;

-- App-level delivery replay protection, distinct from per-account hooks.
CREATE TABLE github_app_deliveries (
    app_id TEXT NOT NULL REFERENCES github_apps(app_id) ON DELETE CASCADE,
    delivery_id TEXT NOT NULL,
    body_hash TEXT NOT NULL,
    event TEXT NOT NULL,
    installation_id INTEGER,
    received_at INTEGER NOT NULL DEFAULT(unixepoch()),
    PRIMARY KEY(app_id,delivery_id),
    UNIQUE(app_id,body_hash)
);

-- A token exchange or an account verification may observe a scope change
-- before a webhook arrives. Do not allow that refresh to expand existing keys.
-- The initial empty v28 snapshot is filled from an authenticated installation.
CREATE TRIGGER github_installation_scope_changed
AFTER UPDATE OF permissions_json,repository_selection ON github_account_meta
WHEN OLD.auth_kind='github_app'
  AND ((OLD.repository_selection<>'' AND OLD.repository_selection<>NEW.repository_selection)
    OR (OLD.permissions_json<>'{}' AND OLD.permissions_json<>NEW.permissions_json))
  AND EXISTS(SELECT 1 FROM access_key_github_grants WHERE account_id=NEW.account_id)
BEGIN
    DELETE FROM access_key_github_grants WHERE account_id=NEW.account_id;
    UPDATE project_keys SET version=version+1,updated=unixepoch() WHERE id=NEW.account_id;
    INSERT INTO jobs(kind,target,actor,status,finished)
        VALUES('github.install.grants_revoked',NEW.account_id,'github-permission-sync','success',unixepoch());
END;
