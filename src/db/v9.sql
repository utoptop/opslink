-- Approval and tool replay are tied to one task and one originating user.
ALTER TABLE ai_sessions ADD COLUMN owner TEXT;
UPDATE ai_sessions SET owner=coalesce(
 (SELECT actor FROM ai_tasks WHERE session_id=ai_sessions.id ORDER BY created LIMIT 1),
 (SELECT username FROM users WHERE role='admin' ORDER BY created_at,username LIMIT 1));
ALTER TABLE ai_tasks ADD COLUMN parent_id TEXT;
ALTER TABLE ai_tasks ADD COLUMN revision INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ai_tasks ADD COLUMN checkpoint TEXT;
ALTER TABLE ai_tasks ADD COLUMN scope TEXT NOT NULL DEFAULT '[]';
ALTER TABLE ai_tasks ADD COLUMN plan TEXT NOT NULL DEFAULT '[]';
ALTER TABLE ai_tasks ADD COLUMN lease TEXT;
ALTER TABLE ai_tasks ADD COLUMN heartbeat INTEGER;
ALTER TABLE ai_tasks ADD COLUMN started INTEGER;
ALTER TABLE ai_tasks ADD COLUMN completed INTEGER;
ALTER TABLE ai_tasks ADD COLUMN active_secs INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ai_tasks ADD COLUMN priority INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ai_tasks ADD COLUMN rounds INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ai_tasks ADD COLUMN calls INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ai_tasks ADD COLUMN retries INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ai_tasks ADD COLUMN reason TEXT;
ALTER TABLE ai_tasks ADD COLUMN result TEXT;
ALTER TABLE ai_tasks ADD COLUMN guard TEXT;
ALTER TABLE ai_tasks ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ai_tasks ADD COLUMN cost REAL;
DROP INDEX one_pending;
CREATE UNIQUE INDEX one_pending ON ai_tasks(session_id) WHERE status NOT IN ('success','completed','cancelled','failed','partially_completed');
CREATE INDEX task_owner_status ON ai_tasks(actor,status,touched);
CREATE TRIGGER ai_rename AFTER UPDATE OF username ON users WHEN NEW.username<>OLD.username BEGIN
 UPDATE ai_sessions SET owner=NEW.username WHERE owner=OLD.username;
 UPDATE ai_tasks SET actor=NEW.username WHERE actor=OLD.username;
END;
CREATE TRIGGER ai_keep_session BEFORE DELETE ON ai_sessions WHEN EXISTS(
 SELECT 1 FROM ai_tasks WHERE session_id=OLD.id AND status NOT IN ('success','completed','cancelled','failed','partially_completed')
) BEGIN SELECT RAISE(ABORT,'task still active'); END;

ALTER TABLE ai_action_proposals RENAME TO approvals_v8;
CREATE TABLE ai_action_proposals (
 id TEXT PRIMARY KEY, host_id TEXT NOT NULL, provider_id TEXT, title TEXT NOT NULL, reason TEXT NOT NULL,
 action_kind TEXT NOT NULL CHECK(action_kind IN ('shell_command','config_patch','docker_action','sysctl_tune')),
 command TEXT NOT NULL, target_path TEXT, config_diff TEXT, new_file_content TEXT,
 risk_level TEXT NOT NULL CHECK(risk_level IN ('low','medium','high','critical')), rollback_plan TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('pending','approved','executing','succeeded','failed','rejected','expired','cancelled','unknown')),
 exit_code INTEGER, output_log TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL,decided_at TEXT,completed_at TEXT,
 task_id TEXT REFERENCES ai_tasks(id) ON DELETE CASCADE, call_id TEXT, step INTEGER, expires INTEGER,
 payload_hash TEXT, resource TEXT, operation TEXT, UNIQUE(task_id,step,call_id), UNIQUE(task_id,operation)
);
INSERT INTO ai_action_proposals
 SELECT id,host_id,provider_id,title,reason,action_kind,command,target_path,config_diff,new_file_content,risk_level,rollback_plan,
 CASE WHEN status='pending' THEN 'expired' WHEN status IN ('approved','executing') THEN 'unknown' ELSE status END,
 exit_code,output_log,created_at,decided_at,completed_at,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM approvals_v8;
DROP TABLE approvals_v8;
CREATE INDEX idx_ai_proposals_host_created ON ai_action_proposals(host_id,created_at DESC);
CREATE INDEX approval_expiry ON ai_action_proposals(status,expires);
CREATE UNIQUE INDEX execution_host ON ai_action_proposals(host_id) WHERE status IN ('approved','executing');
CREATE TABLE ai_action_executions(
 id TEXT PRIMARY KEY,approval_id TEXT NOT NULL UNIQUE REFERENCES ai_action_proposals(id) ON DELETE CASCADE,
 status TEXT NOT NULL, started INTEGER NOT NULL DEFAULT(unixepoch()), finished INTEGER, result TEXT
);
CREATE TABLE ai_task_events(
 seq INTEGER PRIMARY KEY AUTOINCREMENT,task_id TEXT NOT NULL REFERENCES ai_tasks(id) ON DELETE CASCADE,
 event TEXT NOT NULL,info TEXT NOT NULL DEFAULT '{}',created INTEGER NOT NULL DEFAULT(unixepoch())
);
CREATE INDEX task_replay ON ai_task_events(task_id,seq);
CREATE TABLE ai_event_outbox(
 task_id TEXT PRIMARY KEY REFERENCES ai_tasks(id) ON DELETE CASCADE,
 available INTEGER NOT NULL DEFAULT(unixepoch()), attempts INTEGER NOT NULL DEFAULT 0, dead INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE ai_evidence(
 id TEXT PRIMARY KEY,task_id TEXT NOT NULL REFERENCES ai_tasks(id) ON DELETE CASCADE,
 step INTEGER NOT NULL,call_id TEXT NOT NULL,tool TEXT NOT NULL,host TEXT,ok INTEGER NOT NULL,
 result TEXT NOT NULL,digest TEXT NOT NULL,created INTEGER DEFAULT(unixepoch()),UNIQUE(task_id,step,call_id)
);
CREATE TABLE ai_usage_records(
 id INTEGER PRIMARY KEY,task_id TEXT NOT NULL REFERENCES ai_tasks(id) ON DELETE CASCADE,
 provider TEXT NOT NULL,model TEXT NOT NULL,units_in INTEGER,units_out INTEGER,estimate INTEGER NOT NULL,
 estimate_out INTEGER NOT NULL DEFAULT 0,charge REAL,
 duration_ms INTEGER NOT NULL,ok INTEGER NOT NULL,created INTEGER DEFAULT(unixepoch())
);
CREATE INDEX usage_task ON ai_usage_records(task_id,id);
CREATE TRIGGER ai_created AFTER INSERT ON ai_tasks BEGIN
 INSERT INTO ai_task_events(task_id,event) VALUES(NEW.id,'agent.pending');
END;
CREATE TRIGGER ai_transition AFTER UPDATE OF status ON ai_tasks WHEN NEW.status<>OLD.status BEGIN
 UPDATE ai_tasks SET revision=revision+1,touched=unixepoch(),
 completed=CASE WHEN NEW.status IN ('success','completed','failed','cancelled','partially_completed') THEN unixepoch() ELSE NULL END WHERE id=NEW.id;
 INSERT INTO ai_task_events(task_id,event,info) VALUES(NEW.id,'agent.'|| CASE NEW.status WHEN 'success' THEN 'completed' ELSE NEW.status END,json_object('reason',NEW.reason));
 DELETE FROM ai_event_outbox WHERE task_id=NEW.id AND NEW.status<>'recovering';
END;
