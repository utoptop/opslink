-- Metadata only. A lease is a local concurrency fence, never a GitHub token.
CREATE TABLE github_repo_sync (
    account_id TEXT PRIMARY KEY REFERENCES project_keys(id) ON DELETE CASCADE,
    account_version INTEGER NOT NULL,
    automatic INTEGER NOT NULL DEFAULT 0 CHECK (automatic IN (0,1)),
    lease TEXT,
    lease_until INTEGER,
    next_sync INTEGER NOT NULL DEFAULT (unixepoch()),
    synced_at INTEGER,
    error TEXT,
    pages TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX github_repo_sync_due ON github_repo_sync(next_sync) WHERE automatic=1;

CREATE TABLE github_repo_cache (
    account_id TEXT NOT NULL REFERENCES github_repo_sync(account_id) ON DELETE CASCADE,
    repo_id INTEGER NOT NULL,
    page INTEGER NOT NULL,
    full_name TEXT NOT NULL COLLATE NOCASE,
    private INTEGER NOT NULL CHECK (private IN (0,1)),
    updated_at TEXT,
    pushed_at TEXT,
    summary TEXT NOT NULL CHECK(length(CAST(summary AS BLOB)) <= 4096),
    PRIMARY KEY (account_id,repo_id)
);
CREATE INDEX github_repo_names ON github_repo_cache(account_id,full_name);
CREATE INDEX github_repo_page ON github_repo_cache(account_id,page);

-- Never let a resumed or rotated credential inherit a previous snapshot or
-- schedule. Old in-flight responses lose their lease in the same transaction.
CREATE TRIGGER github_repo_account_changed AFTER UPDATE OF version ON project_keys
WHEN OLD.kind='github' AND OLD.version<>NEW.version BEGIN
    DELETE FROM github_repo_sync WHERE account_id=OLD.id;
END;
