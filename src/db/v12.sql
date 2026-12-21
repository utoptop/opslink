-- Expand ai_host_permissions mode CHECK constraint to support 'turbo' (full autonomous AI mode).
-- Drop dependent trigger first so SQLite validates ALTER TABLE RENAME cleanly.
DROP TRIGGER IF EXISTS ai_perm_rename;

CREATE TABLE ai_host_permissions_v12 (
    username TEXT NOT NULL,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    mode TEXT NOT NULL CHECK (mode IN ('basic_monitor', 'deep_diagnostic', 'collab_terminal', 'turbo')) DEFAULT 'basic_monitor',
    updated_by TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (username, host_id)
);

INSERT INTO ai_host_permissions_v12 (username, host_id, mode, updated_by, updated_at)
SELECT username, host_id, mode, updated_by, updated_at
FROM ai_host_permissions;

DROP TABLE ai_host_permissions;
ALTER TABLE ai_host_permissions_v12 RENAME TO ai_host_permissions;

CREATE INDEX IF NOT EXISTS idx_ai_host_permissions_host
    ON ai_host_permissions(host_id);

CREATE TRIGGER IF NOT EXISTS ai_perm_rename AFTER UPDATE OF username ON users
WHEN NEW.username <> OLD.username BEGIN
    UPDATE ai_host_permissions SET username = NEW.username WHERE username = OLD.username;
END;
