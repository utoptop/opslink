-- Keep a real snapshot per half hour beyond the raw sample retention window.
-- Do not extend the lifetime of port/process lists, interface addresses or errors.
CREATE TABLE metric_archive (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    bucket INTEGER NOT NULL,
    sampled_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (host_id,bucket)
);
CREATE INDEX metric_archive_time ON metric_archive(host_id,sampled_at);
CREATE INDEX metric_archive_expire ON metric_archive(bucket);

-- One definition for migration and steady state. Compute the JSON projection
-- only for selected rows. Container readings retain their original precision.
CREATE VIEW metric_archive_source AS
SELECT id,host_id,unixepoch(sampled_at)/1800*1800 AS bucket,sampled_at,
       json_set(payload_json,'$.ports',json('[]'),'$.networks',json('[]'),
                '$.docker_error',NULL,'$.containers',json((
                    SELECT json_group_array(json_set(c.value,'$.ports','','$.image','',
                                                     '$.status','','$.created_at',''))
                    FROM json_each(payload_json,'$.containers') c WHERE c.type='object'
                ))) AS payload_json
FROM host_metrics
WHERE CASE WHEN json_valid(payload_json) THEN
          json_extract(payload_json,'$.host_id')=host_id
          AND json_extract(payload_json,'$.sampled_at')=sampled_at
      ELSE 0 END;

-- Select IDs using the covering host/time index, before touching large payloads.
INSERT INTO metric_archive(host_id,bucket,sampled_at,payload_json)
SELECT host_id,bucket,sampled_at,payload_json FROM metric_archive_source
WHERE id IN (
    SELECT min(id) FROM host_metrics
    WHERE unixepoch(sampled_at) BETWEEN unixepoch()-2592000 AND unixepoch()
    GROUP BY host_id,unixepoch(sampled_at)/1800
);

CREATE TRIGGER archive_metric AFTER INSERT ON host_metrics
WHEN unixepoch(NEW.sampled_at) BETWEEN unixepoch()-2592000 AND unixepoch()
 AND NOT EXISTS (
    SELECT 1 FROM metric_archive
    WHERE host_id=NEW.host_id AND bucket=unixepoch(NEW.sampled_at)/1800*1800
 )
BEGIN
    INSERT INTO metric_archive(host_id,bucket,sampled_at,payload_json)
    SELECT host_id,bucket,sampled_at,payload_json FROM metric_archive_source WHERE id=NEW.id;
END;
