-- A staged credential cannot replace a live agent until a real sample commits.
CREATE TABLE agent_installs (
    host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    digest TEXT UNIQUE NOT NULL,
    job INTEGER UNIQUE NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    expires INTEGER NOT NULL
);
-- Never transfer monitoring credentials to a different machine on an inventory edit.
CREATE TRIGGER agent_target_changed AFTER UPDATE OF hostname, port ON hosts
WHEN NEW.hostname != OLD.hostname OR NEW.port != OLD.port
BEGIN
    DELETE FROM agents WHERE host_id=OLD.id;
    DELETE FROM agent_installs WHERE host_id=OLD.id;
END;
