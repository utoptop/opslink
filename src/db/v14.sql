-- One durable claim per incident and severity. A critical escalation can
-- be triaged once even when a previous warning has already been processed.
CREATE TABLE maintenance_claims (
    incident INTEGER NOT NULL REFERENCES monitor_incidents(id) ON DELETE CASCADE,
    severity TEXT NOT NULL CHECK (severity IN ('warning','critical')),
    job INTEGER REFERENCES jobs(id) ON DELETE SET NULL,
    recovered INTEGER,
    PRIMARY KEY (incident, severity)
);
CREATE INDEX maintenance_job ON maintenance_claims(job);
CREATE INDEX maintenance_open ON maintenance_claims(incident) WHERE recovered IS NULL;
