-- Missing owner row means enabled at revision zero.
CREATE TABLE client_controls(
    owner TEXT PRIMARY KEY NOT NULL REFERENCES users(username) ON DELETE CASCADE ON UPDATE CASCADE,
    paused INTEGER NOT NULL CHECK(paused IN (0,1)),
    revision INTEGER NOT NULL CHECK(revision > 0),
    changed INTEGER NOT NULL DEFAULT(unixepoch())
);
CREATE INDEX client_active_by_key ON client_requests(key_id,status,phase)
 WHERE status IN ('pending','running');
