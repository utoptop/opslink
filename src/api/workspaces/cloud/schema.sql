-- Per-workspace read-only cloud connectors. No raw provider response is stored.
CREATE TABLE ws_cloud_accounts(
 ws TEXT NOT NULL,
 id TEXT NOT NULL,
 group_id TEXT NOT NULL,
 name TEXT NOT NULL,
 provider TEXT NOT NULL CHECK(provider IN ('cloudflare','netcup','aliyun','tencent')),
 region TEXT NOT NULL,
 extra TEXT NOT NULL DEFAULT '[]',
 enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
 version INTEGER NOT NULL DEFAULT 1,
 expires INTEGER,
 encrypted TEXT NOT NULL,
 delegated TEXT,
 service_id TEXT,
 interval_secs INTEGER NOT NULL DEFAULT 0,
 scheduled_at INTEGER,
 last_sync INTEGER,
 next_sync INTEGER NOT NULL DEFAULT 0,
 failures INTEGER NOT NULL DEFAULT 0,
 lease TEXT,
 lease_until INTEGER,
 status TEXT NOT NULL DEFAULT 'unverified',
 summary TEXT NOT NULL DEFAULT '{}',
 PRIMARY KEY(ws,id),
 UNIQUE(ws,group_id,name),
 CHECK((service_id IS NULL AND interval_secs=0 AND scheduled_at IS NULL) OR
       (delegated IS NOT NULL AND service_id IS NOT NULL AND interval_secs BETWEEN 300 AND 86400 AND scheduled_at IS NOT NULL)),
 FOREIGN KEY(ws,service_id) REFERENCES ws_services(ws,id) ON DELETE RESTRICT,
 FOREIGN KEY(ws,group_id) REFERENCES ws_groups(ws,id) ON DELETE RESTRICT
);
CREATE INDEX ws_cloud_syncing ON ws_cloud_accounts(ws,lease_until);
CREATE TABLE ws_cloud_items(
 ws TEXT NOT NULL,
 account TEXT NOT NULL,
 resource TEXT NOT NULL,
 source_id TEXT NOT NULL,
 details TEXT NOT NULL,
 PRIMARY KEY(ws,account,source_id),
 UNIQUE(ws,resource),
 FOREIGN KEY(ws,account) REFERENCES ws_cloud_accounts(ws,id) ON DELETE CASCADE,
 FOREIGN KEY(ws,resource) REFERENCES ws_resources(ws,id) ON DELETE CASCADE
);
CREATE INDEX ws_cloud_page ON ws_cloud_items(ws,account,resource);

CREATE INDEX ws_cloud_expiry ON ws_cloud_accounts(expires) WHERE delegated IS NOT NULL;
CREATE INDEX ws_cloud_due ON ws_cloud_accounts(scheduled_at) WHERE scheduled_at IS NOT NULL;
CREATE TRIGGER ws_cloud_service_revoke AFTER UPDATE OF disabled,permissions,group_ids ON ws_services
WHEN NEW.disabled=1 OR NEW.permissions!=OLD.permissions OR NEW.group_ids!=OLD.group_ids BEGIN
 UPDATE ws_cloud_accounts SET service_id=NULL,delegated=NULL,scheduled_at=NULL,interval_secs=0,lease=NULL,lease_until=NULL,version=version+1 WHERE ws=NEW.ws AND service_id=NEW.id;
END;
