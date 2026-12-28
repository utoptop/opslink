-- Each request is one bounded, immutable preview. Secrets, body and caller
-- admission details are never stored in audit_logs or the job description.
CREATE TABLE github_plans(
 id TEXT PRIMARY KEY NOT NULL, account_id TEXT NOT NULL, actor TEXT NOT NULL,
 operation TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL,
 resource TEXT NOT NULL, risk TEXT NOT NULL, digest TEXT NOT NULL, payload TEXT NOT NULL,
 idempotency_key TEXT NOT NULL, input_digest TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('pending','running','success','failed','unknown','cancelled','rejected','expired')),
 created_at INTEGER NOT NULL DEFAULT(unixepoch()), expires_at INTEGER NOT NULL,
 reviewer TEXT, job_id INTEGER, finished_at INTEGER, result_status INTEGER,
 UNIQUE(account_id,actor,idempotency_key)
);
CREATE INDEX github_plans_page ON github_plans(account_id,created_at DESC,id DESC);
CREATE INDEX github_plans_expiry ON github_plans(status,expires_at);
CREATE UNIQUE INDEX github_plans_exclusive ON github_plans(resource) WHERE status='running';
CREATE TRIGGER github_plan_account_change AFTER UPDATE OF version ON project_keys
WHEN NEW.kind='github' AND OLD.version<>NEW.version BEGIN
 UPDATE github_plans SET status='cancelled',finished_at=unixepoch(),payload=''
 WHERE account_id=OLD.id AND status='pending';
END;
CREATE TRIGGER github_plan_account_removal BEFORE DELETE ON project_keys WHEN OLD.kind='github' BEGIN
 UPDATE github_plans SET status='cancelled',finished_at=unixepoch(),payload=''
 WHERE account_id=OLD.id AND status='pending';
END;
-- Additional restrictions can only narrow the existing account grant.
CREATE TABLE github_agent_policy(
 account_id TEXT PRIMARY KEY NOT NULL REFERENCES project_keys(id) ON DELETE CASCADE,
 revision INTEGER NOT NULL CHECK(revision>0),
 paused INTEGER NOT NULL CHECK(paused IN (0,1)), branches TEXT NOT NULL,
 operations TEXT NOT NULL, updated_at INTEGER NOT NULL DEFAULT(unixepoch())
);

CREATE INDEX github_audit_page ON audit_logs((CASE WHEN json_valid(details_json) THEN json_extract(details_json,'$.account_id') END),id DESC)
WHERE category='github';
-- A revoked, replaced or changed grant must not revive an older preview.
CREATE TRIGGER github_plan_grant_delete BEFORE DELETE ON access_key_github_grants BEGIN
 UPDATE github_plans SET status='cancelled',finished_at=unixepoch(),payload=''
 WHERE account_id=OLD.account_id AND actor=OLD.key_kind||':'||OLD.key_id AND status='pending';
END;
CREATE TRIGGER github_plan_grant_change BEFORE UPDATE ON access_key_github_grants BEGIN
 UPDATE github_plans SET status='cancelled',finished_at=unixepoch(),payload=''
 WHERE account_id=OLD.account_id AND actor=OLD.key_kind||':'||OLD.key_id AND status='pending';
END;
