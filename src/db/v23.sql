-- Independent, opt-in capabilities. No SSH or result access is granted by migration.
CREATE TABLE monitor_ssh_grants(
 host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
 owner TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE ON UPDATE CASCADE,
 generation TEXT NOT NULL, epoch TEXT NOT NULL, binding TEXT NOT NULL, sealed TEXT NOT NULL,
 locked INTEGER NOT NULL DEFAULT 0 CHECK(locked IN(0,1)), updated INTEGER NOT NULL DEFAULT(unixepoch())
);
CREATE TABLE client_result_grants(
 key_id TEXT NOT NULL, host_id TEXT NOT NULL, grant_id TEXT NOT NULL UNIQUE,
 locked INTEGER NOT NULL DEFAULT 0 CHECK(locked IN(0,1)), updated INTEGER NOT NULL DEFAULT(unixepoch()),
 PRIMARY KEY(key_id,host_id),
 FOREIGN KEY(key_id,host_id) REFERENCES client_targets(key_id,host_id) ON DELETE CASCADE
);
-- Snapshot the grant at submission. Re-enrollment must never grant access to an old result.
CREATE TABLE client_output_links(
 task_id TEXT PRIMARY KEY REFERENCES client_requests(id) ON DELETE CASCADE,
 grant_id TEXT NOT NULL REFERENCES client_result_grants(grant_id) ON DELETE CASCADE
);
CREATE INDEX client_output_grant ON client_output_links(grant_id);
CREATE TRIGGER result_revoke AFTER UPDATE OF generation,revoked ON client_keys
WHEN OLD.generation!=NEW.generation OR NEW.revoked IS NOT NULL
BEGIN DELETE FROM client_result_grants WHERE key_id=OLD.id; END;
CREATE TRIGGER monitor_user_revoke AFTER UPDATE OF disabled,role,password,otp ON users
WHEN NEW.role!='admin' OR NEW.disabled=1 OR OLD.password IS NOT NEW.password OR OLD.otp IS NOT NEW.otp
BEGIN DELETE FROM monitor_ssh_grants WHERE owner=NEW.username; END;
CREATE TRIGGER monitor_host_revoke AFTER UPDATE OF hostname,port,username,auth_type,jump_host_id,encrypted_password,encrypted_private_key,encrypted_passphrase ON hosts
WHEN OLD.hostname IS NOT NEW.hostname OR OLD.port IS NOT NEW.port OR OLD.username IS NOT NEW.username
 OR OLD.auth_type IS NOT NEW.auth_type OR OLD.jump_host_id IS NOT NEW.jump_host_id
 OR OLD.encrypted_password IS NOT NEW.encrypted_password OR OLD.encrypted_private_key IS NOT NEW.encrypted_private_key
 OR OLD.encrypted_passphrase IS NOT NEW.encrypted_passphrase
BEGIN
 DELETE FROM monitor_ssh_grants WHERE host_id=OLD.id;
 DELETE FROM client_result_grants WHERE host_id=OLD.id;
END;
CREATE TRIGGER monitor_trust_revoke AFTER DELETE ON known_hosts
BEGIN DELETE FROM monitor_ssh_grants WHERE host_id IN (SELECT id FROM hosts WHERE hostname=OLD.hostname AND port=OLD.port); END;
CREATE TRIGGER monitor_trust_update AFTER UPDATE OF algorithm,fingerprint ON known_hosts
WHEN OLD.algorithm IS NOT NEW.algorithm OR OLD.fingerprint IS NOT NEW.fingerprint
BEGIN DELETE FROM monitor_ssh_grants WHERE host_id IN (SELECT id FROM hosts WHERE hostname=OLD.hostname AND port=OLD.port); END;
