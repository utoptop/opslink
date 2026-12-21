-- Tenant records never grant legacy access. Members authenticate as the existing
-- user. Personal remains the only projection of the historical controller.
CREATE TABLE ws_spaces(
 id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN('personal','team')),
 organization TEXT NOT NULL, policy TEXT NOT NULL DEFAULT '{"approvals":1,"production_approvals":2,"max_batch":5,"window_start":0,"window_end":24}',
 revision INTEGER NOT NULL DEFAULT 1, created INTEGER NOT NULL DEFAULT(unixepoch())
);
CREATE TABLE ws_subaccounts(username TEXT PRIMARY KEY REFERENCES users(username) ON UPDATE CASCADE ON DELETE CASCADE);
CREATE TABLE ws_members(
 ws TEXT NOT NULL REFERENCES ws_spaces, username TEXT NOT NULL REFERENCES users(username) ON UPDATE CASCADE ON DELETE CASCADE,
 role TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0, group_ids TEXT NOT NULL DEFAULT '[]',
 PRIMARY KEY(ws,username)
);
CREATE INDEX ws_member_idx ON ws_members(username,disabled);
CREATE TABLE ws_roles(ws TEXT NOT NULL REFERENCES ws_spaces,name TEXT NOT NULL,permissions TEXT NOT NULL,PRIMARY KEY(ws,name));
CREATE TABLE ws_invites(
 digest TEXT PRIMARY KEY,ws TEXT NOT NULL REFERENCES ws_spaces,username TEXT NOT NULL REFERENCES users(username) ON UPDATE CASCADE ON DELETE CASCADE,
 issuer TEXT NOT NULL REFERENCES users(username) ON UPDATE CASCADE ON DELETE CASCADE,role TEXT NOT NULL,group_ids TEXT NOT NULL,
 expires INTEGER NOT NULL, UNIQUE(ws,username)
);
CREATE TABLE ws_groups(ws TEXT NOT NULL REFERENCES ws_spaces,id TEXT NOT NULL,name TEXT NOT NULL,project TEXT NOT NULL,environment TEXT NOT NULL,
 PRIMARY KEY(ws,id),UNIQUE(ws,project,environment,name));
CREATE TABLE ws_services(
 ws TEXT NOT NULL REFERENCES ws_spaces,id TEXT NOT NULL,name TEXT NOT NULL,permissions TEXT NOT NULL,group_ids TEXT NOT NULL,
 disabled INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(ws,id),UNIQUE(ws,name)
);
CREATE TABLE ws_keys(
 id TEXT PRIMARY KEY,ws TEXT NOT NULL,service_id TEXT NOT NULL,name TEXT NOT NULL,hint TEXT NOT NULL,digest TEXT NOT NULL UNIQUE,
 previous TEXT UNIQUE,overlap_until INTEGER,disabled INTEGER NOT NULL DEFAULT 0,revoked INTEGER,expires INTEGER NOT NULL,
 permissions TEXT NOT NULL,group_ids TEXT NOT NULL,host_ids TEXT NOT NULL,last_used INTEGER,last_source TEXT,
 version INTEGER NOT NULL DEFAULT 1, FOREIGN KEY(ws,service_id) REFERENCES ws_services(ws,id)
);
CREATE INDEX ws_key_idx ON ws_keys(ws,service_id);
CREATE TABLE ws_resources(
 ws TEXT NOT NULL,id TEXT NOT NULL,group_id TEXT NOT NULL,kind TEXT NOT NULL,name TEXT NOT NULL,external_id TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'unknown',
 labels TEXT NOT NULL DEFAULT '[]',version INTEGER NOT NULL DEFAULT 1,updated INTEGER NOT NULL DEFAULT(unixepoch()),
 PRIMARY KEY(ws,id),UNIQUE(ws,kind,external_id),FOREIGN KEY(ws,group_id) REFERENCES ws_groups(ws,id));
CREATE INDEX ws_resource_idx ON ws_resources(ws,group_id);
CREATE INDEX ws_host_idx ON ws_resources(kind,external_id);
CREATE TABLE ws_changes(seq INTEGER PRIMARY KEY AUTOINCREMENT,ws TEXT NOT NULL,id TEXT NOT NULL,group_id TEXT NOT NULL,kind TEXT NOT NULL,external_id TEXT NOT NULL,
 deleted INTEGER NOT NULL DEFAULT 0,changed INTEGER DEFAULT(unixepoch()),UNIQUE(ws,id));
CREATE INDEX ws_changed_idx ON ws_changes(ws,seq);
CREATE TABLE ws_edges(
 ws TEXT NOT NULL,source TEXT NOT NULL,target TEXT NOT NULL,relation TEXT NOT NULL,confirmed INTEGER NOT NULL,
 PRIMARY KEY(ws,source,target),FOREIGN KEY(ws,source) REFERENCES ws_resources(ws,id) ON DELETE CASCADE,
 FOREIGN KEY(ws,target) REFERENCES ws_resources(ws,id) ON DELETE CASCADE,CHECK(source<>target));
CREATE TABLE ws_bindings(ws TEXT NOT NULL,resource TEXT NOT NULL,kid TEXT NOT NULL,generation INTEGER NOT NULL,epoch TEXT NOT NULL,
 PRIMARY KEY(ws,resource), FOREIGN KEY(ws,resource) REFERENCES ws_resources(ws,id) ON DELETE CASCADE,
 FOREIGN KEY(kid) REFERENCES client_keys(id) ON DELETE CASCADE);
CREATE TABLE ws_audit(
 id INTEGER PRIMARY KEY AUTOINCREMENT,ws TEXT NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,resource TEXT NOT NULL,
 result TEXT NOT NULL,at INTEGER NOT NULL,previous TEXT NOT NULL,digest TEXT NOT NULL);
CREATE INDEX ws_audit_time ON ws_audit(ws,id);
CREATE TRIGGER ws_audit_immutable BEFORE UPDATE ON ws_audit BEGIN SELECT RAISE(ABORT,'Immutable audit'); END;
CREATE TRIGGER ws_audit_no_delete BEFORE DELETE ON ws_audit BEGIN SELECT RAISE(ABORT,'Immutable audit'); END;
CREATE TABLE ws_plans(
 id TEXT PRIMARY KEY,ws TEXT NOT NULL REFERENCES ws_spaces,request_id TEXT NOT NULL,actor TEXT NOT NULL,
 action TEXT NOT NULL,plan TEXT NOT NULL,version TEXT NOT NULL,required INTEGER NOT NULL,priority INTEGER NOT NULL,
 status TEXT NOT NULL,created INTEGER NOT NULL DEFAULT(unixepoch()),expires INTEGER NOT NULL,finished INTEGER,result TEXT,
 identity TEXT NOT NULL, request_hash TEXT NOT NULL,UNIQUE(ws,actor,request_id)
);
CREATE INDEX ws_plan_state ON ws_plans(ws,status,priority,created);
CREATE TABLE ws_reviews(plan_id TEXT NOT NULL REFERENCES ws_plans,username TEXT NOT NULL REFERENCES users(username) ON UPDATE CASCADE ON DELETE CASCADE,
 version TEXT NOT NULL,at INTEGER NOT NULL DEFAULT(unixepoch()),PRIMARY KEY(plan_id,username));
CREATE TABLE ws_versions(ws TEXT NOT NULL,resource TEXT NOT NULL,rev INTEGER NOT NULL,config TEXT NOT NULL,plan_id TEXT NOT NULL REFERENCES ws_plans,
 created INTEGER NOT NULL DEFAULT(unixepoch()), PRIMARY KEY(ws,resource,rev));
CREATE TABLE ws_events(id INTEGER PRIMARY KEY AUTOINCREMENT,ws TEXT NOT NULL,resource TEXT NOT NULL,actor TEXT NOT NULL,
 action TEXT NOT NULL,result TEXT NOT NULL,at INTEGER NOT NULL DEFAULT(unixepoch()),severity TEXT NOT NULL DEFAULT 'info',seen INTEGER NOT NULL DEFAULT 1,
 UNIQUE(ws,resource,action));
CREATE INDEX ws_events_by_time ON ws_events(ws,at);
CREATE TRIGGER ws_resource_add AFTER INSERT ON ws_resources BEGIN
 DELETE FROM ws_changes WHERE ws=NEW.ws AND id=NEW.id;
 INSERT INTO ws_changes(ws,id,group_id,kind,external_id) VALUES(NEW.ws,NEW.id,NEW.group_id,NEW.kind,NEW.external_id);
END;
CREATE TRIGGER ws_resource_update AFTER UPDATE ON ws_resources BEGIN
 DELETE FROM ws_changes WHERE ws=OLD.ws AND id=OLD.id;
 INSERT INTO ws_changes(ws,id,group_id,kind,external_id) VALUES(NEW.ws,NEW.id,NEW.group_id,NEW.kind,NEW.external_id);
END;
CREATE TRIGGER ws_resource_remove AFTER DELETE ON ws_resources BEGIN
 DELETE FROM ws_changes WHERE ws=OLD.ws AND id=OLD.id;
 INSERT INTO ws_changes(ws,id,group_id,kind,external_id,deleted) VALUES(OLD.ws,OLD.id,OLD.group_id,OLD.kind,OLD.external_id,1);
END;
CREATE TRIGGER ws_members_change AFTER UPDATE OF disabled,role,group_ids ON ws_members BEGIN
 DELETE FROM ws_invites WHERE ws=OLD.ws AND (username=OLD.username OR issuer=OLD.username);
 DELETE FROM ws_reviews WHERE username=OLD.username AND plan_id IN(SELECT id FROM ws_plans WHERE ws=OLD.ws AND status IN ('pending_approval','queued'));
 UPDATE ws_plans SET status='cancelled',finished=unixepoch() WHERE ws=OLD.ws AND actor=OLD.username AND status IN('pending_approval','queued');
END;
CREATE TRIGGER ws_members_remove AFTER DELETE ON ws_members BEGIN
 DELETE FROM ws_invites WHERE ws=OLD.ws AND (username=OLD.username OR issuer=OLD.username);
 DELETE FROM ws_reviews WHERE username=OLD.username AND plan_id IN(SELECT id FROM ws_plans WHERE ws=OLD.ws AND status IN ('pending_approval','queued'));
 UPDATE ws_plans SET status='cancelled',finished=unixepoch() WHERE ws=OLD.ws AND actor=OLD.username AND status IN('pending_approval','queued');
END;
CREATE TRIGGER ws_cancel_service AFTER UPDATE OF disabled,revoked,version ON ws_keys BEGIN
 UPDATE ws_plans SET status='cancelled',finished=unixepoch() WHERE ws=OLD.ws AND actor='machine:'||OLD.id AND status IN('pending_approval','queued');
END;
INSERT INTO ws_spaces(id,name,kind,organization) VALUES('personal','个人工作空间','personal','OpsLink');
INSERT INTO ws_members(ws,username,role) SELECT 'personal',username,CASE role WHEN 'admin' THEN 'owner' WHEN 'approver' THEN 'auditor' ELSE 'viewer' END FROM users;
CREATE TRIGGER ws_personal_owner AFTER INSERT ON users WHEN NEW.role='admin' BEGIN
 INSERT OR IGNORE INTO ws_members(ws,username,role) VALUES('personal',NEW.username,'owner');
END;
INSERT INTO ws_groups(ws,id,name,project,environment) VALUES('personal','default','默认主机','OpsLink','production');
INSERT INTO ws_resources(ws,id,group_id,kind,name,external_id,labels) SELECT 'personal',id,'default','host',name,id,tags FROM hosts;
CREATE TRIGGER ws_personal_host AFTER INSERT ON hosts BEGIN
 INSERT INTO ws_resources(ws,id,group_id,kind,name,external_id,labels) VALUES('personal',NEW.id,'default','host',NEW.name,NEW.id,NEW.tags);
END;
CREATE TRIGGER ws_host_refresh AFTER UPDATE ON hosts BEGIN
 DELETE FROM ws_resources WHERE ws<>'personal' AND kind='host' AND external_id=OLD.id AND
 (NEW.hostname IS NOT OLD.hostname OR NEW.port IS NOT OLD.port OR NEW.username IS NOT OLD.username OR NEW.jump_host_id IS NOT OLD.jump_host_id);
 UPDATE ws_resources SET name=NEW.name,labels=NEW.tags,updated=unixepoch(),version=version+1 WHERE kind='host' AND external_id=NEW.id;
END;
CREATE TRIGGER ws_host_deleted AFTER DELETE ON hosts BEGIN
 DELETE FROM ws_resources WHERE kind='host' AND external_id=OLD.id;
END;

-- Mapped application metadata stays in personal. No repo URLs, env, users,
-- passwords, deployment manifests or credential references are copied.
CREATE TRIGGER ws_no_reuse AFTER UPDATE OF username,disabled ON users BEGIN
 UPDATE ws_plans SET status='cancelled',finished=unixepoch() WHERE actor=OLD.username AND status IN('pending_approval','queued');
 DELETE FROM ws_reviews WHERE username IN(NEW.username,OLD.username) AND plan_id IN(SELECT id FROM ws_plans WHERE status IN('pending_approval','queued'));
 DELETE FROM ws_invites WHERE issuer IN(OLD.username,NEW.username) OR username IN(OLD.username,NEW.username);
END;
CREATE TRIGGER ws_cancel_deleted BEFORE DELETE ON users BEGIN
 UPDATE ws_plans SET status='cancelled',finished=unixepoch() WHERE actor=OLD.username AND status IN('pending_approval','queued');
END;
CREATE INDEX ws_edges_target ON ws_edges(ws,target,confirmed);
CREATE INDEX ws_plans_workspace ON ws_plans(ws,created DESC);
CREATE INDEX ws_plans_expiry ON ws_plans(expires) WHERE status IN('queued','pending_approval');

INSERT INTO ws_resources(ws,id,group_id,kind,name,external_id,state)
 SELECT 'personal','legacy:service:'||id,'default',iif(action='compose','compose','application'),name,'legacy:service:'||id,'registered' FROM project_services;
INSERT INTO ws_edges SELECT 'personal','legacy:service:'||id,host_id,'runs_on',1 FROM project_services;
CREATE TRIGGER ws_service_add AFTER INSERT ON project_services BEGIN
 INSERT INTO ws_resources(ws,id,group_id,kind,name,external_id,state) VALUES('personal','legacy:service:'||NEW.id,'default',iif(NEW.action='compose','compose','application'),NEW.name,'legacy:service:'||NEW.id,'registered');
 INSERT INTO ws_edges VALUES('personal','legacy:service:'||NEW.id,NEW.host_id,'runs_on',1);
END;
CREATE TRIGGER ws_service_refresh AFTER UPDATE ON project_services BEGIN
 UPDATE ws_resources SET name=NEW.name,state='registered',kind=iif(NEW.action='compose','compose','application'),updated=unixepoch(),version=version+1 WHERE ws='personal' AND id='legacy:service:'||OLD.id;
 DELETE FROM ws_edges WHERE ws='personal' AND source='legacy:service:'||OLD.id AND relation='runs_on' AND target=OLD.host_id;
 INSERT OR IGNORE INTO ws_edges VALUES('personal','legacy:service:'||NEW.id,NEW.host_id,'runs_on',1);
END;
CREATE TRIGGER ws_service_remove AFTER DELETE ON project_services BEGIN
 DELETE FROM ws_resources WHERE ws='personal' AND id='legacy:service:'||OLD.id;
END;

INSERT INTO ws_resources(ws,id,group_id,kind,name,external_id,state)
 SELECT 'personal','legacy:db:'||id,'default','database',name,'legacy:db:'||id,status FROM postgres_services;
INSERT INTO ws_edges SELECT 'personal','legacy:db:'||id,host_id,'runs_on',1 FROM postgres_services;
CREATE TRIGGER ws_db_add AFTER INSERT ON postgres_services BEGIN
 INSERT INTO ws_resources(ws,id,group_id,kind,name,external_id,state) VALUES('personal','legacy:db:'||NEW.id,'default','database',NEW.name,'legacy:db:'||NEW.id,NEW.status);
 INSERT INTO ws_edges VALUES('personal','legacy:db:'||NEW.id,NEW.host_id,'runs_on',1);
END;
CREATE TRIGGER ws_db_refresh AFTER UPDATE ON postgres_services BEGIN
 UPDATE ws_resources SET name=NEW.name,state=NEW.status,kind='database',updated=unixepoch(),version=version+1 WHERE ws='personal' AND id='legacy:db:'||OLD.id;
 DELETE FROM ws_edges WHERE ws='personal' AND source='legacy:db:'||OLD.id AND relation='runs_on' AND target=OLD.host_id;
 INSERT OR IGNORE INTO ws_edges VALUES('personal','legacy:db:'||NEW.id,NEW.host_id,'runs_on',1);
END;
CREATE TRIGGER ws_db_remove AFTER DELETE ON postgres_services BEGIN
 DELETE FROM ws_resources WHERE ws='personal' AND id='legacy:db:'||OLD.id;
END;
CREATE TABLE ws_workflows(
 id TEXT PRIMARY KEY,ws TEXT NOT NULL,actor TEXT NOT NULL,name TEXT NOT NULL,
 targets TEXT NOT NULL,diagnostic TEXT NOT NULL,condition TEXT NOT NULL,
 interval_secs INTEGER NOT NULL,next_run INTEGER NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,
 last_event INTEGER NOT NULL DEFAULT 0,previous TEXT REFERENCES ws_plans(id),created INTEGER NOT NULL DEFAULT(unixepoch()),
 FOREIGN KEY(ws,actor) REFERENCES ws_members(ws,username) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX ws_workflow_due ON ws_workflows(next_run) WHERE enabled=1;
CREATE TRIGGER ws_pause_edited AFTER UPDATE OF role,disabled,group_ids ON ws_members BEGIN
 UPDATE ws_workflows SET enabled=0 WHERE ws=NEW.ws AND actor=NEW.username;
END;
CREATE TRIGGER ws_pause_account AFTER UPDATE OF disabled,username ON users BEGIN
 UPDATE ws_workflows SET enabled=0 WHERE actor IN(NEW.username,OLD.username);
END;
