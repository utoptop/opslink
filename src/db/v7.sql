ALTER TABLE users ADD COLUMN vault_wrap TEXT;
CREATE TABLE recovery_codes (
 digest TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE ON UPDATE CASCADE,
 envelope TEXT NOT NULL, created INTEGER DEFAULT(unixepoch())
);
CREATE TABLE agents (
 host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
 digest TEXT NOT NULL UNIQUE, last_seen INTEGER, version TEXT, created INTEGER DEFAULT(unixepoch())
);
CREATE TABLE ai_tasks (
 id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES ai_sessions(id) ON DELETE CASCADE,
 user_message TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL, actor TEXT NOT NULL,
 status TEXT NOT NULL, payload TEXT, partial TEXT, touched INTEGER DEFAULT(unixepoch()),
 created INTEGER DEFAULT(unixepoch()), attempts INTEGER DEFAULT 1, has_tools INTEGER NOT NULL DEFAULT 0,
 in_units INTEGER NOT NULL DEFAULT 0, out_units INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX ai_task_time ON ai_tasks(touched DESC);
CREATE UNIQUE INDEX one_pending ON ai_tasks(session_id) WHERE status IN ('queued','running','interrupted');
CREATE TABLE route_stats (
 provider TEXT PRIMARY KEY, successful INTEGER DEFAULT 0, failed INTEGER DEFAULT 0,
 latency INTEGER DEFAULT 0, last_failure INTEGER DEFAULT 0, input_tokens INTEGER DEFAULT 0, output_tokens INTEGER DEFAULT 0
);

