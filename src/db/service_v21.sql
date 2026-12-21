-- Per-client, per-target capabilities. Only AEAD ciphertext is stored here.
CREATE TABLE client_ssh_grants(
 key_id TEXT NOT NULL,
 host_id TEXT NOT NULL,
 generation TEXT NOT NULL,
 epoch TEXT NOT NULL,
 binding TEXT NOT NULL,
 sealed TEXT NOT NULL,
 locked INTEGER NOT NULL DEFAULT 0 CHECK(locked IN (0,1)),
 updated INTEGER NOT NULL DEFAULT(unixepoch()),
 PRIMARY KEY(key_id,host_id),
 FOREIGN KEY(key_id,host_id) REFERENCES client_targets(key_id,host_id) ON DELETE CASCADE
);
CREATE TRIGGER client_service_key_change AFTER UPDATE OF digest,revoked ON client_keys
WHEN NEW.revoked IS NOT NULL OR OLD.digest IS NOT NEW.digest
BEGIN
 DELETE FROM client_ssh_grants WHERE key_id=OLD.id;
END;
CREATE TRIGGER client_service_credential_change
AFTER UPDATE OF auth_type,encrypted_password,encrypted_private_key,encrypted_passphrase ON hosts
WHEN OLD.auth_type IS NOT NEW.auth_type OR OLD.encrypted_password IS NOT NEW.encrypted_password
 OR OLD.encrypted_private_key IS NOT NEW.encrypted_private_key OR OLD.encrypted_passphrase IS NOT NEW.encrypted_passphrase
BEGIN
 DELETE FROM client_ssh_grants WHERE host_id=OLD.id;
END;
-- Never release a previously queued/awaiting SSH change under a new grant.
-- In-flight work is separately rechecked, and cannot safely be retried.
CREATE TRIGGER client_service_changed AFTER UPDATE OF epoch ON client_ssh_grants
WHEN OLD.epoch <> NEW.epoch
BEGIN
 UPDATE client_requests SET status='rejected',phase='cancelled',finished=unixepoch(),payload=''
 WHERE key_id=OLD.key_id AND host_id=OLD.host_id AND svc=1
   AND (status='pending' OR (status='running' AND phase='queued'));
END;
CREATE TRIGGER client_service_removed AFTER DELETE ON client_ssh_grants
BEGIN
 UPDATE client_requests SET status='rejected',phase='cancelled',finished=unixepoch(),payload=''
 WHERE key_id=OLD.key_id AND host_id=OLD.host_id AND svc=1
   AND (status='pending' OR (status='running' AND phase='queued'));
END;
