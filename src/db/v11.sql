-- Per-user, per-host AI Copilot permission mode policies.
-- Modes:
--   basic_monitor   : basic read-only metrics/logs & L1 proposals
--   deep_diagnostic : controlled SSH diagnostic sessions & 14 deep read-only profiles
--   collab_terminal : deep_diagnostic + read-only access to user-shared collaborative terminal output
CREATE TABLE IF NOT EXISTS ai_host_permissions (
    username TEXT NOT NULL,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    mode TEXT NOT NULL CHECK (mode IN ('basic_monitor', 'deep_diagnostic', 'collab_terminal')) DEFAULT 'basic_monitor',
    updated_by TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (username, host_id)
);

CREATE INDEX IF NOT EXISTS idx_ai_host_permissions_host
    ON ai_host_permissions(host_id);

CREATE TRIGGER IF NOT EXISTS ai_perm_rename AFTER UPDATE OF username ON users
WHEN NEW.username <> OLD.username BEGIN
    UPDATE ai_host_permissions SET username = NEW.username WHERE username = OLD.username;
END;
