-- Side tables preserve v21 client rows and their rowids for the PG record store.
-- Missing access/admission = original grants, normal priority, first token.
CREATE TABLE client_access(
 key_id TEXT PRIMARY KEY REFERENCES client_keys(id) ON DELETE CASCADE,
 host_tags TEXT NOT NULL DEFAULT '[]', tools TEXT NOT NULL DEFAULT '[]',
 actions TEXT NOT NULL DEFAULT '{}',
 priority INTEGER NOT NULL DEFAULT 1 CHECK(priority BETWEEN 0 AND 2),
 disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0,1)),
 serial INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE client_previous(
 key_id TEXT PRIMARY KEY REFERENCES client_keys(id) ON DELETE CASCADE,
 digest TEXT NOT NULL UNIQUE, hint TEXT NOT NULL, serial INTEGER NOT NULL,
 valid_until INTEGER NOT NULL
);
CREATE INDEX client_previous_expiry ON client_previous(valid_until);
CREATE TABLE client_admissions(
 task_id TEXT PRIMARY KEY REFERENCES client_requests(id) ON DELETE CASCADE,
 serial INTEGER NOT NULL, priority INTEGER NOT NULL CHECK(priority BETWEEN 0 AND 2)
);
-- Only a bounded handover with unchanged grants keeps SSH delegation.
DROP TRIGGER client_service_key_change;
CREATE TRIGGER client_service_key_change AFTER UPDATE OF digest,revoked,generation ON client_keys
WHEN NEW.revoked IS NOT NULL OR NEW.generation<>OLD.generation OR
 (OLD.digest<>NEW.digest AND NOT EXISTS(SELECT 1 FROM client_previous
  WHERE key_id=OLD.id AND digest=OLD.digest AND valid_until>unixepoch()))
BEGIN
 DELETE FROM client_previous WHERE key_id=OLD.id;
 DELETE FROM client_ssh_grants WHERE key_id=OLD.id;
END;
-- Old callers may have enqueued work while the handover was active.
CREATE TRIGGER client_overlap_finished AFTER DELETE ON client_previous
BEGIN
 UPDATE client_requests SET status='rejected',phase='cancelled',finished=unixepoch(),payload=''
 WHERE key_id=OLD.key_id AND (status='pending' OR (status='running' AND phase='queued'))
 AND COALESCE((SELECT serial FROM client_admissions WHERE task_id=client_requests.id),0)=OLD.serial;
END;
