-- One explicit, read-only DNS recommendation policy per probe identity.
CREATE TABLE ws_failover(
 id TEXT PRIMARY KEY,ws TEXT NOT NULL,owner TEXT NOT NULL REFERENCES users(username) ON UPDATE CASCADE ON DELETE CASCADE,
 key_id TEXT NOT NULL UNIQUE REFERENCES client_keys(id) ON DELETE CASCADE,
 dns4 TEXT NOT NULL,dns6 TEXT NOT NULL,primary_id TEXT NOT NULL,backup_id TEXT NOT NULL,witness TEXT NOT NULL,
 settings TEXT NOT NULL,binding TEXT NOT NULL,state TEXT NOT NULL,
 created INTEGER NOT NULL DEFAULT(unixepoch()),
 UNIQUE(ws,dns4),UNIQUE(ws,dns6),
 FOREIGN KEY(ws,dns4) REFERENCES ws_resources(ws,id) ON DELETE CASCADE,
 FOREIGN KEY(ws,dns6) REFERENCES ws_resources(ws,id) ON DELETE CASCADE,
 FOREIGN KEY(ws,primary_id) REFERENCES ws_resources(ws,id) ON DELETE CASCADE,
 FOREIGN KEY(ws,backup_id) REFERENCES ws_resources(ws,id) ON DELETE CASCADE,
 FOREIGN KEY(ws,witness) REFERENCES ws_resources(ws,id) ON DELETE CASCADE
);
CREATE INDEX ws_failover_owner ON ws_failover(ws,owner);
