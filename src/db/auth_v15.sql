-- The provider's immutable subject is hashed. Never store provider access or ID tokens.
CREATE TABLE IF NOT EXISTS sso_links (
    provider TEXT NOT NULL CHECK (provider IN ('google','github')),
    subject TEXT NOT NULL,
    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE ON UPDATE CASCADE,
    created INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (provider,subject),
    UNIQUE(username,provider)
);
-- State is one-time, tied to a browser cookie (and to the existing session for linking).
CREATE TABLE IF NOT EXISTS sso_flows (
    digest TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    session TEXT REFERENCES sessions(token_hash) ON DELETE CASCADE,
    pending_user TEXT REFERENCES users(username) ON DELETE CASCADE ON UPDATE CASCADE,
    pending_subject TEXT,
    remember INTEGER NOT NULL,
    expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sso_expires ON sso_flows(expires);
CREATE TRIGGER IF NOT EXISTS sso_cancel_pending AFTER UPDATE OF password,otp,disabled ON users
BEGIN
    DELETE FROM sso_flows WHERE pending_user=OLD.username;
END;
ALTER TABLE sessions ADD COLUMN cache_secs INTEGER NOT NULL DEFAULT 0;
