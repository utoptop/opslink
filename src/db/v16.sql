-- Project names live within the workspace. A service is isolated by its immutable id.
CREATE TABLE projects(
 id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, description TEXT NOT NULL DEFAULT '',
 version INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE project_environments(
 id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE RESTRICT,
 name TEXT NOT NULL COLLATE NOCASE,version INTEGER NOT NULL DEFAULT 1, UNIQUE(project_id,name)
);
CREATE TABLE project_services(
 id TEXT PRIMARY KEY, environment_id TEXT NOT NULL REFERENCES project_environments(id) ON DELETE RESTRICT,
 name TEXT NOT NULL COLLATE NOCASE,host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE RESTRICT,
 repo TEXT NOT NULL,git_ref TEXT NOT NULL,key_id TEXT REFERENCES project_keys(id) ON DELETE RESTRICT,
 manifest TEXT NOT NULL,action TEXT NOT NULL CHECK(action IN ('pull','compose')),
 version INTEGER NOT NULL DEFAULT 1, UNIQUE(environment_id,name)
);
CREATE INDEX service_hosts ON project_services(host_id);
CREATE INDEX service_key ON project_services(key_id);
ALTER TABLE project_releases ADD COLUMN service_id TEXT;
CREATE INDEX service_releases ON project_releases(service_id,created DESC);
CREATE TABLE github_registration(id INTEGER PRIMARY KEY CHECK(id=1),secret TEXT NOT NULL);
CREATE TABLE github_registration_flows(digest TEXT PRIMARY KEY,session TEXT NOT NULL UNIQUE REFERENCES sessions(token_hash) ON DELETE CASCADE,expires INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ops_active_jobs ON jobs(status) WHERE status='running';
CREATE INDEX IF NOT EXISTS releases_by_credential ON project_releases(key_id) WHERE status='running';
CREATE TABLE postgres_services (
 id TEXT PRIMARY KEY, environment_id TEXT NOT NULL REFERENCES project_environments(id) ON DELETE RESTRICT,
 host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE RESTRICT, name TEXT NOT NULL COLLATE NOCASE,
 database_name TEXT NOT NULL, username TEXT NOT NULL, host_stamp TEXT NOT NULL, fingerprint TEXT NOT NULL,
 status TEXT NOT NULL, actor TEXT NOT NULL, updated INTEGER NOT NULL DEFAULT(unixepoch()), last_backup INTEGER,
 UNIQUE(environment_id,name));

CREATE INDEX IF NOT EXISTS jobs_by_target ON jobs(target,id DESC);
