ALTER TABLE ai_usage_records ADD COLUMN metadata TEXT NOT NULL DEFAULT '{}';
CREATE INDEX usage_created ON ai_usage_records(created,task_id);
CREATE INDEX evidence_call ON ai_evidence(task_id,call_id);
