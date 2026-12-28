-- Keep users as the only login store. Renames retain the principal and
-- recreating a deleted login never revives its membership.
CREATE TABLE iam_users(
 id TEXT PRIMARY KEY NOT NULL, username TEXT NOT NULL UNIQUE REFERENCES users(username) ON UPDATE CASCADE ON DELETE CASCADE);
INSERT INTO iam_users SELECT lower(hex(randomblob(16))),username FROM users;
CREATE TRIGGER iam_user_created AFTER INSERT ON users BEGIN
 INSERT INTO iam_users VALUES(lower(hex(randomblob(16))),NEW.username);
END;
CREATE TABLE iam_orgs(
 id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, legacy INTEGER NOT NULL DEFAULT 0 CHECK(legacy IN(0,1)),
 independent_review INTEGER NOT NULL DEFAULT 0 CHECK(independent_review IN(0,1)),
 revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>0),created_at INTEGER NOT NULL DEFAULT(unixepoch()));
CREATE TABLE iam_spaces(
 ws TEXT PRIMARY KEY NOT NULL REFERENCES ws_spaces(id) ON DELETE CASCADE,
 org TEXT NOT NULL REFERENCES iam_orgs(id),paused INTEGER NOT NULL DEFAULT 0 CHECK(paused IN(0,1)),
 denies TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(denies)), UNIQUE(org,ws));
CREATE INDEX iam_space_org ON iam_spaces(org);
-- Never derive identity from a display label, especially across tenants.
INSERT INTO iam_orgs(id,name,legacy) SELECT 'legacy-'||id,organization,1 FROM ws_spaces WHERE kind='team';
INSERT INTO iam_spaces(ws,org) SELECT id,'legacy-'||id FROM ws_spaces WHERE kind='team';
CREATE TRIGGER iam_legacy_space AFTER INSERT ON ws_spaces WHEN NEW.kind='team' BEGIN
 INSERT INTO iam_orgs(id,name,legacy) VALUES('legacy-'||NEW.id,NEW.organization,1);
 INSERT INTO iam_spaces(ws,org) VALUES(NEW.id,'legacy-'||NEW.id);
END;
CREATE TABLE iam_members(
 org TEXT NOT NULL REFERENCES iam_orgs(id), user_id TEXT NOT NULL REFERENCES iam_users(id) ON DELETE CASCADE,
 role TEXT NOT NULL,disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN(0,1)),
 expires_at INTEGER,denies TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(denies)),
 PRIMARY KEY(org,user_id), CHECK(role!='owner' OR (disabled=0 AND expires_at IS NULL AND denies='[]')));
CREATE UNIQUE INDEX iam_one_owner ON iam_members(org) WHERE role='owner';
CREATE INDEX iam_members_user ON iam_members(user_id,org);
-- Disabling or removing the other administrator must never reopen the
-- single-owner bootstrap path for ordinary permission changes.
CREATE TRIGGER iam_review_on_join AFTER INSERT ON iam_members WHEN NEW.role='admin' BEGIN
 UPDATE iam_orgs SET independent_review=1 WHERE id=NEW.org;
END;
CREATE TRIGGER iam_review_on_promotion AFTER UPDATE OF role ON iam_members WHEN NEW.role='admin' BEGIN
 UPDATE iam_orgs SET independent_review=1 WHERE id=NEW.org;
END;
CREATE TRIGGER iam_owner_guard BEFORE DELETE ON iam_members WHEN OLD.role='owner' BEGIN
 SELECT RAISE(ABORT,'Transfer organization ownership first');
END;
CREATE TABLE iam_roles(org TEXT NOT NULL REFERENCES iam_orgs(id), name TEXT NOT NULL, permissions TEXT NOT NULL CHECK(json_valid(permissions)),PRIMARY KEY(org,name));
CREATE TABLE iam_teams(org TEXT NOT NULL REFERENCES iam_orgs(id),id TEXT NOT NULL,name TEXT NOT NULL,
 denies TEXT NOT NULL CHECK(json_valid(denies)),PRIMARY KEY(org,id),UNIQUE(org,name));
CREATE TABLE iam_team_members(org TEXT NOT NULL,team_id TEXT NOT NULL,user_id TEXT NOT NULL,PRIMARY KEY(org,team_id,user_id),
 FOREIGN KEY(org,team_id) REFERENCES iam_teams(org,id) ON DELETE CASCADE,
 FOREIGN KEY(org,user_id) REFERENCES iam_members(org,user_id) ON DELETE CASCADE);
CREATE INDEX iam_team_user ON iam_team_members(org,user_id);
CREATE TABLE iam_team_spaces(org TEXT NOT NULL,team_id TEXT NOT NULL,ws TEXT NOT NULL,role TEXT NOT NULL,PRIMARY KEY(org,team_id,ws),
 FOREIGN KEY(org,team_id) REFERENCES iam_teams(org,id) ON DELETE CASCADE,
 FOREIGN KEY(org,ws) REFERENCES iam_spaces(org,ws) ON DELETE CASCADE);
CREATE INDEX iam_team_ws ON iam_team_spaces(ws,org);
CREATE TABLE iam_blocks(ws TEXT NOT NULL REFERENCES iam_spaces(ws) ON DELETE CASCADE,user_id TEXT NOT NULL REFERENCES iam_users(id) ON DELETE CASCADE,PRIMARY KEY(ws,user_id));
CREATE TABLE iam_invites(digest TEXT PRIMARY KEY NOT NULL,org TEXT NOT NULL REFERENCES iam_orgs(id),
 user_id TEXT NOT NULL REFERENCES iam_users(id) ON DELETE CASCADE,issuer TEXT NOT NULL REFERENCES iam_users(id) ON DELETE CASCADE,
 role TEXT NOT NULL,expires_at INTEGER NOT NULL, UNIQUE(org,user_id));
CREATE TABLE iam_approvals(id TEXT PRIMARY KEY NOT NULL,org TEXT NOT NULL REFERENCES iam_orgs(id),
 actor_id TEXT NOT NULL REFERENCES iam_users(id) ON DELETE CASCADE,subject_id TEXT REFERENCES iam_users(id) ON DELETE CASCADE,
 revision INTEGER NOT NULL,action TEXT NOT NULL,change TEXT NOT NULL,expires_at INTEGER NOT NULL,
 digest TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','cancelled','expired')),
 reviewer_id TEXT,created_at INTEGER NOT NULL DEFAULT(unixepoch()));
CREATE INDEX iam_queue ON iam_approvals(org,status,expires_at);
CREATE UNIQUE INDEX iam_once ON iam_approvals(org,digest) WHERE status='pending';
CREATE TABLE iam_events(seq INTEGER PRIMARY KEY AUTOINCREMENT,org TEXT NOT NULL,actor_id TEXT NOT NULL,operation TEXT NOT NULL,
 subject TEXT NOT NULL,outcome TEXT NOT NULL,trace_id TEXT NOT NULL,at INTEGER NOT NULL DEFAULT(unixepoch()));
CREATE INDEX iam_events_page ON iam_events(org,seq);
CREATE TRIGGER iam_events_immutable BEFORE UPDATE ON iam_events BEGIN SELECT RAISE(ABORT,'Immutable IAM audit'); END;
CREATE TRIGGER iam_events_keep BEFORE DELETE ON iam_events BEGIN SELECT RAISE(ABORT,'Immutable IAM audit'); END;
CREATE TABLE iam_devices(id TEXT PRIMARY KEY NOT NULL,token TEXT NOT NULL UNIQUE REFERENCES sessions(token_hash) ON DELETE CASCADE,
 device TEXT NOT NULL DEFAULT 'Unknown');
INSERT INTO iam_devices(id,token) SELECT lower(hex(randomblob(16))),token_hash FROM sessions;
CREATE TRIGGER iam_session AFTER INSERT ON sessions BEGIN
 INSERT INTO iam_devices(id,token) VALUES(lower(hex(randomblob(16))),NEW.token_hash);
END;
