-- Keep the original samples and v19 chart archive untouched. Host policy
-- values are nullable so changes to the global policy remain effective.
CREATE TABLE monitor_host_policy (
    host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    interval_secs INTEGER CHECK(interval_secs BETWEEN 10 AND 300),
    cpu INTEGER CHECK(cpu BETWEEN 1 AND 100),
    ram INTEGER CHECK(ram BETWEEN 1 AND 100),
    disk INTEGER CHECK(disk BETWEEN 1 AND 100),
    duration INTEGER CHECK(duration BETWEEN 0 AND 86400),
    mute_until INTEGER
);
CREATE TABLE metric_rollups (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    bucket INTEGER NOT NULL, first_at TEXT NOT NULL, last_at TEXT NOT NULL,
    cpu_min REAL, cpu_max REAL, cpu_sum REAL, cpu_n INTEGER NOT NULL,
    ram_min REAL, ram_max REAL, ram_sum REAL, ram_n INTEGER NOT NULL,
    disk_min REAL, disk_max REAL, disk_sum REAL, disk_n INTEGER NOT NULL,
    rx_min REAL, rx_max REAL, rx_sum REAL, rx_n INTEGER NOT NULL,
    tx_min REAL, tx_max REAL, tx_sum REAL, tx_n INTEGER NOT NULL,
    containers_min REAL, containers_max REAL, containers_sum REAL, containers_n INTEGER NOT NULL,
    PRIMARY KEY(host_id,bucket)
);
CREATE INDEX metric_rollups_expire ON metric_rollups(bucket);

-- Missing counters must not lower averages. Ignore historical virtual
-- mounts, including devfs=100% reported by pre-2.9 Darwin collectors.
CREATE VIEW metric_values AS
SELECT id, host_id, sampled_at, unixepoch(sampled_at)/1800*1800 AS bucket,
    cpu_percent AS cpu, CASE WHEN mem_total_kb>0 THEN mem_used_percent END AS ram,
    CASE WHEN json_array_length(payload_json,'$.disks')>0 THEN
        CASE WHEN json_extract(payload_json,'$.os_info') LIKE 'Darwin%' THEN
            (SELECT max(json_extract(value,'$.used_percent')) FROM json_each(payload_json,'$.disks')
             WHERE json_extract(value,'$.filesystem') NOT IN ('devfs','procfs','sysfs','tmpfs','map')
             AND json_extract(value,'$.mount_point') NOT LIKE '/System/Volumes/%')
        ELSE disk_max_percent END
    END AS disk,
    net_rx_bps AS rx, net_tx_bps AS tx,
    CASE WHEN json_extract(payload_json,'$.docker_available')=1 THEN container_running END AS containers
FROM host_metrics WHERE json_valid(payload_json);

INSERT INTO metric_rollups
SELECT host_id, bucket, min(sampled_at), max(sampled_at),
    min(cpu),max(cpu),sum(cpu),count(cpu),
    min(ram),max(ram),sum(ram),count(ram),
    min(disk),max(disk),sum(disk),count(disk),
    min(rx),max(rx),sum(rx),count(rx),
    min(tx),max(tx),sum(tx),count(tx),
    min(containers),max(containers),sum(containers),count(containers)
FROM metric_values WHERE bucket BETWEEN unixepoch()-2593800 AND unixepoch()
GROUP BY host_id,bucket;

CREATE TRIGGER metric_rollups_add AFTER INSERT ON host_metrics
WHEN unixepoch(NEW.sampled_at) BETWEEN unixepoch()-2592000 AND unixepoch()
BEGIN
    INSERT INTO metric_rollups
    SELECT host_id, bucket, min(sampled_at), max(sampled_at),
    min(cpu),max(cpu),sum(cpu),count(cpu),
    min(ram),max(ram),sum(ram),count(ram),
    min(disk),max(disk),sum(disk),count(disk),
    min(rx),max(rx),sum(rx),count(rx),
    min(tx),max(tx),sum(tx),count(tx),
    min(containers),max(containers),sum(containers),count(containers)
    FROM metric_values WHERE id=NEW.id GROUP BY host_id,bucket
    ON CONFLICT(host_id,bucket) DO UPDATE SET
    first_at=min(first_at,excluded.first_at), last_at=max(last_at,excluded.last_at),
    cpu_min=coalesce(min(cpu_min,excluded.cpu_min),cpu_min,excluded.cpu_min),
    cpu_max=coalesce(max(cpu_max,excluded.cpu_max),cpu_max,excluded.cpu_max),
    cpu_sum=coalesce(cpu_sum,0)+coalesce(excluded.cpu_sum,0), cpu_n=cpu_n+excluded.cpu_n,
    ram_min=coalesce(min(ram_min,excluded.ram_min),ram_min,excluded.ram_min),
    ram_max=coalesce(max(ram_max,excluded.ram_max),ram_max,excluded.ram_max),
    ram_sum=coalesce(ram_sum,0)+coalesce(excluded.ram_sum,0), ram_n=ram_n+excluded.ram_n,
    disk_min=coalesce(min(disk_min,excluded.disk_min),disk_min,excluded.disk_min),
    disk_max=coalesce(max(disk_max,excluded.disk_max),disk_max,excluded.disk_max),
    disk_sum=coalesce(disk_sum,0)+coalesce(excluded.disk_sum,0), disk_n=disk_n+excluded.disk_n,
    rx_min=coalesce(min(rx_min,excluded.rx_min),rx_min,excluded.rx_min),
    rx_max=coalesce(max(rx_max,excluded.rx_max),rx_max,excluded.rx_max),
    rx_sum=coalesce(rx_sum,0)+coalesce(excluded.rx_sum,0), rx_n=rx_n+excluded.rx_n,
    tx_min=coalesce(min(tx_min,excluded.tx_min),tx_min,excluded.tx_min),
    tx_max=coalesce(max(tx_max,excluded.tx_max),tx_max,excluded.tx_max),
    tx_sum=coalesce(tx_sum,0)+coalesce(excluded.tx_sum,0), tx_n=tx_n+excluded.tx_n,
    containers_min=coalesce(min(containers_min,excluded.containers_min),containers_min,excluded.containers_min),
    containers_max=coalesce(max(containers_max,excluded.containers_max),containers_max,excluded.containers_max),
    containers_sum=coalesce(containers_sum,0)+coalesce(excluded.containers_sum,0), containers_n=containers_n+excluded.containers_n;
END;
