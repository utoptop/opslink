-- Turbo is a time-limited grant. It never changes a credential's regular mode.
ALTER TABLE client_keys ADD COLUMN turbo_until INTEGER;
ALTER TABLE client_keys ADD COLUMN turbo_epoch TEXT;
ALTER TABLE client_requests ADD COLUMN mode TEXT NOT NULL DEFAULT 'approval'
    CHECK(mode IN ('approval','direct','turbo'));
UPDATE client_requests SET mode='direct' WHERE key_id IN (SELECT id FROM client_keys WHERE direct=1);

-- Never put tool arguments, remote output, user-agent strings or bearer values here.
CREATE TABLE client_calls(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id TEXT NOT NULL REFERENCES client_keys(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL, tool TEXT NOT NULL, host_id TEXT, request_id TEXT,
    created INTEGER NOT NULL DEFAULT(unixepoch()), duration_ms INTEGER NOT NULL,
    status TEXT NOT NULL
);
CREATE INDEX client_call_key ON client_calls(key_id,id DESC);
CREATE INDEX client_call_time ON client_calls(created);
CREATE TRIGGER client_calls_prune AFTER INSERT ON client_calls WHEN NEW.id%128=0
BEGIN
    DELETE FROM client_calls WHERE id<=NEW.id-10000 OR created<unixepoch()-2592000;
END;

CREATE INDEX client_review ON client_requests((status='pending') DESC, created DESC);
CREATE TRIGGER client_turbo_revoke AFTER UPDATE OF revoked ON client_keys WHEN NEW.revoked IS NOT NULL
BEGIN
    UPDATE client_keys SET turbo_until=NULL,turbo_epoch=NULL WHERE id=NEW.id;
END;
