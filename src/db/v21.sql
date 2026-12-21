-- Preserve v17 CHECK constraints, rowids and old request IDs. status remains the
-- legacy projection. phase refines it for newer clients.
ALTER TABLE client_requests ADD COLUMN phase TEXT CHECK(phase IN ('queued','cancelled','timeout'));
ALTER TABLE client_requests ADD COLUMN svc INTEGER NOT NULL DEFAULT 0 CHECK(svc IN (0,1));
ALTER TABLE client_requests ADD COLUMN wait_ms INTEGER;
ALTER TABLE client_requests ADD COLUMN child_job INTEGER;
ALTER TABLE client_requests ADD COLUMN generation INTEGER NOT NULL DEFAULT 0;
ALTER TABLE client_keys ADD COLUMN generation INTEGER NOT NULL DEFAULT 0;
CREATE INDEX requests_active_host ON client_requests(host_id,status) WHERE status IN ('pending','running');
CREATE TRIGGER queued_key_removed AFTER UPDATE OF revoked,generation ON client_keys
WHEN NEW.revoked IS NOT NULL OR NEW.generation<>OLD.generation BEGIN
  UPDATE client_requests SET status='rejected',phase='cancelled',finished=unixepoch(),payload=''
  WHERE key_id=NEW.id AND (status='pending' OR (status='running' AND phase='queued'));
END;
CREATE TRIGGER queued_host_removed AFTER DELETE ON client_targets BEGIN
  UPDATE client_requests SET status='rejected',phase='cancelled',finished=unixepoch(),payload=''
  WHERE key_id=OLD.key_id AND host_id=OLD.host_id AND status='running' AND phase='queued';
END;
