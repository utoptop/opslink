-- Cross-workspace cloud account references (zero credential duplication) and
-- idempotent, reversible legacy cloud credential migration ledger.
CREATE TABLE ws_cloud_shares (
    owner_ws TEXT NOT NULL,
    account_id TEXT NOT NULL,
    target_ws TEXT NOT NULL,
    target_group_id TEXT NOT NULL,
    allow_write INTEGER NOT NULL DEFAULT 0 CHECK(allow_write IN (0, 1)),
    granted_by TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY(owner_ws, account_id, target_ws),
    CHECK(owner_ws != target_ws),
    FOREIGN KEY(owner_ws, account_id) REFERENCES ws_cloud_accounts(ws, id) ON DELETE CASCADE,
    FOREIGN KEY(target_ws, target_group_id) REFERENCES ws_groups(ws, id) ON DELETE CASCADE
);
CREATE INDEX ws_cloud_shares_target ON ws_cloud_shares(target_ws, target_group_id);

CREATE TABLE cloud_key_migrations (
    legacy_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    legacy_ciphertext TEXT NOT NULL,
    legacy_verified INTEGER,
    target_ws TEXT NOT NULL,
    target_account_id TEXT NOT NULL,
    migrated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    rolled_back_at INTEGER
);
