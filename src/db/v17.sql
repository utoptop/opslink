-- SSO keys only wrap an existing vault for a previously verified link.
ALTER TABLE sso_links ADD COLUMN vault_wrap TEXT;

CREATE TABLE client_keys(
 id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE ON UPDATE CASCADE,
 name TEXT NOT NULL, digest TEXT NOT NULL UNIQUE, hint TEXT NOT NULL, scopes TEXT NOT NULL,
 direct INTEGER NOT NULL DEFAULT 0 CHECK(direct IN(0,1)),
 created INTEGER NOT NULL DEFAULT(unixepoch()),expires INTEGER NOT NULL,
 last_used INTEGER, revoked INTEGER
);
CREATE INDEX client_owner ON client_keys(owner,created DESC);
CREATE TABLE client_targets(
 key_id TEXT NOT NULL REFERENCES client_keys(id) ON DELETE CASCADE,
 host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
 PRIMARY KEY(key_id,host_id)
);
CREATE INDEX client_by_host ON client_targets(host_id);
CREATE TABLE client_requests(
 id TEXT PRIMARY KEY, key_id TEXT NOT NULL REFERENCES client_keys(id) ON DELETE CASCADE,
 request_id TEXT NOT NULL, host_id TEXT NOT NULL, tool TEXT NOT NULL, digest TEXT NOT NULL,
 stamp TEXT NOT NULL, payload TEXT NOT NULL, result TEXT,
 started INTEGER, status TEXT NOT NULL CHECK(status IN('pending','running','success','failed','rejected','expired','unknown')),
 created INTEGER NOT NULL DEFAULT(unixepoch()), finished INTEGER,
 UNIQUE(key_id,request_id)
);
CREATE INDEX client_pending ON client_requests(status,created);
CREATE INDEX client_history ON client_requests(key_id,created DESC);
CREATE TRIGGER client_revoke AFTER UPDATE OF username,role,password,disabled,otp ON users
WHEN OLD.username<>NEW.username OR OLD.role<>NEW.role OR OLD.password IS NOT NEW.password
 OR OLD.disabled<>NEW.disabled OR OLD.otp IS NOT NEW.otp
BEGIN
 UPDATE client_keys SET revoked=unixepoch() WHERE owner IN(OLD.username,NEW.username) AND revoked IS NULL;
END;
CREATE TRIGGER client_cancel AFTER UPDATE OF revoked ON client_keys WHEN NEW.revoked IS NOT NULL
BEGIN
 UPDATE client_requests SET status='rejected',finished=unixepoch(),payload='' WHERE key_id=NEW.id AND status='pending';
END;
CREATE TRIGGER client_host_remove AFTER DELETE ON client_targets
BEGIN
 UPDATE client_requests SET status='rejected',finished=unixepoch(),payload='' WHERE key_id=OLD.key_id AND host_id=OLD.host_id AND status='pending';
END;

CREATE INDEX client_expiry ON client_requests(finished) WHERE finished IS NOT NULL;
-- A client authorized on one server cannot follow a repurposed host record.
CREATE TRIGGER client_host_change AFTER UPDATE OF hostname,port,username,jump_host_id ON hosts
WHEN OLD.hostname IS NOT NEW.hostname OR OLD.port IS NOT NEW.port OR OLD.username IS NOT NEW.username OR OLD.jump_host_id IS NOT NEW.jump_host_id
BEGIN
 DELETE FROM client_targets WHERE host_id IN (WITH RECURSIVE dep(id) AS (SELECT OLD.id UNION SELECT h.id FROM hosts h JOIN dep ON h.jump_host_id=dep.id) SELECT id FROM dep);
END;
CREATE TRIGGER client_trust_removed AFTER DELETE ON known_hosts
BEGIN
 DELETE FROM client_targets WHERE host_id IN (WITH RECURSIVE dep(id) AS (SELECT id FROM hosts WHERE hostname=OLD.hostname AND port=OLD.port UNION SELECT h.id FROM hosts h JOIN dep ON h.jump_host_id=dep.id) SELECT id FROM dep);
END;
CREATE TRIGGER client_trust_changed AFTER UPDATE OF algorithm,fingerprint ON known_hosts
WHEN OLD.fingerprint IS NOT NEW.fingerprint OR OLD.algorithm IS NOT NEW.algorithm
BEGIN
 DELETE FROM client_targets WHERE host_id IN (WITH RECURSIVE dep(id) AS (SELECT id FROM hosts WHERE hostname=OLD.hostname AND port=OLD.port UNION SELECT h.id FROM hosts h JOIN dep ON h.jump_host_id=dep.id) SELECT id FROM dep);
END;
