-- Secret values are encrypted by the same user vault as SSH credentials.
CREATE TABLE project_keys (
 id TEXT PRIMARY KEY,
 kind TEXT NOT NULL CHECK(kind IN ('github','cloudflare')),
 label TEXT NOT NULL COLLATE NOCASE UNIQUE,
 ciphertext TEXT NOT NULL,
 version INTEGER NOT NULL DEFAULT 1,
 updated INTEGER NOT NULL DEFAULT(unixepoch()),
 verified INTEGER
);
-- The approved plan is immutable. A credential id is a historical reference:
-- deleting a credential must never delete past deployment records.
CREATE TABLE project_releases (
 id TEXT PRIMARY KEY,
 project TEXT NOT NULL,
 repo TEXT NOT NULL,
 git_ref TEXT NOT NULL,
 revision TEXT NOT NULL,
 action TEXT NOT NULL CHECK(action IN ('pull','compose')),
 manifest TEXT NOT NULL,
 host_id TEXT NOT NULL,
 host_stamp TEXT NOT NULL,
 fingerprint TEXT NOT NULL,
 key_id TEXT,
 key_version INTEGER,
 actor TEXT NOT NULL,
 created INTEGER NOT NULL DEFAULT(unixepoch()),
 session_hash TEXT,
 job INTEGER REFERENCES jobs(id) ON DELETE SET NULL,
 status TEXT NOT NULL DEFAULT 'planned' CHECK(status IN ('planned','running','success','failed','unknown','reviewed')),
 report TEXT NOT NULL DEFAULT ''
);
CREATE INDEX project_history ON project_releases(status,created);
CREATE UNIQUE INDEX project_active ON project_releases(project) WHERE status IN ('running','unknown');
