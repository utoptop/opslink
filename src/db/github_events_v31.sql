-- A webhook credential is independent of the API credential. Never use a PAT
-- or a GitHub App private key to authenticate requests on the public endpoint.
CREATE TABLE github_webhooks (
    account_id TEXT PRIMARY KEY REFERENCES project_keys(id) ON DELETE CASCADE,
    version INTEGER NOT NULL CHECK (version>0),
    enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
    events_json TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    secret_fingerprint TEXT NOT NULL UNIQUE,
    background TEXT,
    updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

-- GitHub's HMAC covers the body but not the delivery/event headers. Preserve
-- both uniqueness constraints across restarts, retries and webhook rotation.
-- Store only an allowlisted summary, never a raw body, signature or log.
CREATE TABLE github_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL REFERENCES github_webhooks(account_id) ON DELETE CASCADE,
    account_version INTEGER NOT NULL,
    hook_version INTEGER NOT NULL,
    delivery_id TEXT NOT NULL,
    body_hash TEXT NOT NULL,
    event TEXT NOT NULL,
    summary TEXT NOT NULL CHECK (length(CAST(summary AS BLOB)) <= 2048),
    status TEXT NOT NULL CHECK (status IN ('pending','processed','ignored','failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt INTEGER NOT NULL DEFAULT (unixepoch()),
    received_at INTEGER NOT NULL DEFAULT (unixepoch()),
    processed_at INTEGER,
    error TEXT,
    service_ids TEXT NOT NULL DEFAULT '[]' CHECK (length(CAST(service_ids AS BLOB)) <= 8192),
    UNIQUE (account_id, delivery_id),
    UNIQUE (account_id, body_hash)
);
CREATE INDEX github_delivery_page ON github_deliveries(account_id, id DESC);
CREATE INDEX github_delivery_due ON github_deliveries(next_attempt, id) WHERE status='pending';
CREATE INDEX github_delivery_attention ON github_deliveries(account_id,status)
    WHERE status IN ('pending','failed');
