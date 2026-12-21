CREATE TABLE users(
 username TEXT PRIMARY KEY, role TEXT NOT NULL CHECK(role IN ('admin','viewer','approver')),
 password TEXT NOT NULL, otp TEXT, last_step INTEGER NOT NULL DEFAULT -1,
 disabled INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE identities(
 token TEXT PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
 username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
 grant_epoch TEXT
);
CREATE TABLE collectors(
 host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
 target TEXT NOT NULL, secret TEXT NOT NULL, public TEXT NOT NULL
);
CREATE TABLE jobs(
 id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, target TEXT NOT NULL, actor TEXT NOT NULL,
 started INTEGER NOT NULL DEFAULT(unixepoch()), finished INTEGER, status TEXT NOT NULL DEFAULT 'running',
 report TEXT NOT NULL DEFAULT ''
);
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE hourly(
 host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE, hour INTEGER NOT NULL,
 samples INTEGER NOT NULL, cpu REAL, cpu_count INTEGER NOT NULL, peak REAL, ram REAL, disk REAL, rx REAL, tx REAL,
 PRIMARY KEY(host_id,hour)
);
CREATE TABLE alerts_sent(id INTEGER REFERENCES monitor_incidents(id) ON DELETE CASCADE, channel TEXT, resolved INTEGER NOT NULL, PRIMARY KEY(id,channel));
CREATE TABLE reviews(proposal TEXT PRIMARY KEY, reviewer TEXT NOT NULL, decision TEXT NOT NULL, ts INTEGER DEFAULT(unixepoch()));
CREATE TABLE runbooks(id TEXT PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL);

CREATE TRIGGER metric_rollup AFTER INSERT ON host_metrics BEGIN
 INSERT INTO hourly VALUES(NEW.host_id,unixepoch(NEW.sampled_at)/3600*3600,1,coalesce(NEW.cpu_percent,0),NEW.cpu_percent IS NOT NULL,NEW.cpu_percent,NEW.mem_used_percent,NEW.disk_max_percent,NEW.net_rx_bps,NEW.net_tx_bps)
 ON CONFLICT(host_id,hour) DO UPDATE SET samples=samples+1,cpu=cpu+excluded.cpu,cpu_count=cpu_count+excluded.cpu_count,
 peak=coalesce(max(peak,excluded.peak),peak,excluded.peak),ram=ram+excluded.ram,disk=max(disk,excluded.disk),
 rx=coalesce(max(rx,excluded.rx),rx,excluded.rx),tx=coalesce(max(tx,excluded.tx),tx,excluded.tx);
END;
CREATE INDEX jobs_kind_started ON jobs(kind,started);
CREATE INDEX hourly_expire ON hourly(hour);
INSERT OR IGNORE INTO hourly
SELECT host_id,unixepoch(sampled_at)/3600*3600,count(*),coalesce(sum(cpu_percent),0),
       count(cpu_percent),max(cpu_percent),sum(mem_used_percent),max(disk_max_percent),max(net_rx_bps),max(net_tx_bps)
FROM host_metrics WHERE unixepoch(sampled_at) >= unixepoch()-7776000 GROUP BY 1,2;
