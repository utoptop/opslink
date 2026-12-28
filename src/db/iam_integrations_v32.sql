-- Existing credentials remain in the legacy personal administration domain.
-- Never infer ownership from the last verifier, the account label or an email.
-- Keys created after this migration start closed until their creation audit.
CREATE TABLE iam_github_owners (
    account_id TEXT PRIMARY KEY NOT NULL REFERENCES project_keys(id) ON DELETE CASCADE,
    creator TEXT REFERENCES users(username) ON UPDATE CASCADE ON DELETE SET NULL,
    captured INTEGER NOT NULL DEFAULT 0 CHECK(captured IN (0,1)),
    revocations INTEGER NOT NULL DEFAULT 0
);
CREATE TRIGGER iam_github_private_create AFTER INSERT ON project_keys
WHEN NEW.kind='github' BEGIN
    INSERT INTO iam_github_owners(account_id) VALUES(NEW.id);
END;
CREATE TRIGGER iam_github_private_creator AFTER INSERT ON jobs
WHEN NEW.kind IN ('github.account.create','github.install') AND NEW.status='success' BEGIN
    UPDATE iam_github_owners SET creator=NEW.actor,captured=1
    WHERE account_id=NEW.target AND captured=0
      AND EXISTS(SELECT 1 FROM users WHERE username=NEW.actor AND disabled=0 AND role='admin');
END;
CREATE TABLE iam_cloud_owners (
    ws TEXT NOT NULL CHECK(ws='personal'),
    account_id TEXT NOT NULL,
    creator TEXT REFERENCES users(username) ON UPDATE CASCADE ON DELETE SET NULL,
    revocations INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(ws,account_id),
    FOREIGN KEY(ws,account_id) REFERENCES ws_cloud_accounts(ws,id) ON DELETE CASCADE
);

-- References only. GitHub tokens, private keys and Cloud credentials stay
-- encrypted at their source. A binding never creates a key grant.
CREATE TABLE ws_github_bindings (
    ws TEXT NOT NULL CHECK(ws<>'personal'),
    account_id TEXT NOT NULL REFERENCES project_keys(id) ON DELETE CASCADE,
    group_id TEXT NOT NULL,
    allow_write INTEGER NOT NULL DEFAULT 0 CHECK(allow_write IN (0,1)),
    allow_delete INTEGER NOT NULL DEFAULT 0 CHECK(allow_delete IN (0,1) AND allow_delete<=allow_write),
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
    granted_by TEXT NOT NULL,
    updated INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY(ws,account_id),
    FOREIGN KEY(ws,group_id) REFERENCES ws_groups(ws,id) ON DELETE CASCADE
);
CREATE INDEX github_binding_source ON ws_github_bindings(account_id,ws);

-- In particular a new binding cannot awaken a legacy unbound grant. Clearing
-- a grant also clears its unattended envelope and cancels pending previews
-- through the existing github_plan_grant_delete trigger.
CREATE TRIGGER iam_github_binding_created AFTER INSERT ON ws_github_bindings BEGIN
    DELETE FROM access_key_github_grants
    WHERE account_id=NEW.account_id AND (key_kind,key_id) IN
      (SELECT key_kind,key_id FROM access_key_profiles WHERE workspace_id=NEW.ws);
END;
CREATE TRIGGER iam_github_binding_changed AFTER UPDATE ON ws_github_bindings BEGIN
    DELETE FROM access_key_github_grants
    WHERE account_id=OLD.account_id AND (key_kind,key_id) IN
      (SELECT key_kind,key_id FROM access_key_profiles WHERE workspace_id=OLD.ws);
END;
CREATE TRIGGER iam_github_binding_removed AFTER DELETE ON ws_github_bindings BEGIN
    DELETE FROM access_key_github_grants
    WHERE account_id=OLD.account_id AND (key_kind,key_id) IN
      (SELECT key_kind,key_id FROM access_key_profiles WHERE workspace_id=OLD.ws);
END;

-- A share moved to another group must not move existing key grants with it.
-- v26 already handles share deletion and write -> read downgrades.
CREATE TRIGGER iam_cloud_share_moved AFTER UPDATE OF target_group_id ON ws_cloud_shares
WHEN OLD.target_group_id<>NEW.target_group_id BEGIN
    DELETE FROM access_key_cloud_grants
    WHERE owner_ws=OLD.owner_ws AND account_id=OLD.account_id AND (key_kind,key_id) IN
      (SELECT key_kind,key_id FROM access_key_profiles WHERE workspace_id=OLD.target_ws);
END;

-- Renaming preserves ownership through the foreign key. Disabling, demoting
-- or deleting the owner suspends new private credentials and their references
-- without deleting the encrypted source or touching unowned legacy records.
CREATE TRIGGER iam_integrations_principal_disabled AFTER UPDATE OF disabled,role ON users
WHEN (OLD.disabled=0 AND NEW.disabled=1) OR (OLD.role='admin' AND NEW.role<>'admin') BEGIN
    UPDATE iam_github_owners SET revocations=revocations+1 WHERE creator=NEW.username;
    UPDATE iam_cloud_owners SET revocations=revocations+1 WHERE creator=NEW.username;
END;
CREATE TRIGGER iam_suspend_private_github AFTER UPDATE OF creator,revocations ON iam_github_owners
WHEN (OLD.creator IS NOT NULL AND NEW.creator IS NULL) OR OLD.revocations<>NEW.revocations BEGIN
    UPDATE github_account_meta SET disabled_at=unixepoch(),verify_generation=verify_generation+1,
        updated_at=unixepoch() WHERE account_id=NEW.account_id;
    UPDATE project_keys SET version=version+1,updated=unixepoch() WHERE id=NEW.account_id;
    UPDATE github_webhooks SET enabled=0,background=NULL,updated_at=unixepoch() WHERE account_id=NEW.account_id;
    UPDATE ws_github_bindings SET active=0,version=version+1,updated=unixepoch()
        WHERE account_id=NEW.account_id AND active=1;
    DELETE FROM access_key_github_grants WHERE account_id=NEW.account_id;
END;
CREATE TRIGGER iam_suspend_private_cloud AFTER UPDATE OF creator,revocations ON iam_cloud_owners
WHEN (OLD.creator IS NOT NULL AND NEW.creator IS NULL) OR OLD.revocations<>NEW.revocations BEGIN
    UPDATE ws_cloud_accounts SET enabled=0,delegated=NULL,service_id=NULL,interval_secs=0,
        scheduled_at=NULL,lease=NULL,lease_until=NULL,version=version+1
        WHERE ws=NEW.ws AND id=NEW.account_id;
    DELETE FROM ws_cloud_shares WHERE owner_ws=NEW.ws AND account_id=NEW.account_id;
    DELETE FROM access_key_cloud_grants WHERE owner_ws=NEW.ws AND account_id=NEW.account_id;
END;
