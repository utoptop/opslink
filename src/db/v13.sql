-- OpsLink AI Copilot 2.0 — Comprehensive Backward-Compatible Schema v13
-- Preserves 100% of existing ai_providers, ai_sessions, ai_messages, ai_files,
-- ai_tasks, ai_action_proposals, ai_usage_records, and ai_host_permissions rows.
-- Note: PRAGMA foreign_keys is toggled OFF outside this transaction in src/db/mod.rs.

-- Defensive guards for minimal legacy recovery test fixtures that skip v3/v4:
CREATE TABLE IF NOT EXISTS ai_providers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    provider_type TEXT NOT NULL,
    base_url TEXT NOT NULL,
    model TEXT NOT NULL,
    encrypted_api_key TEXT NOT NULL,
    proxy_mode TEXT NOT NULL DEFAULT 'global',
    encrypted_custom_proxy_url TEXT,
    is_default INTEGER NOT NULL DEFAULT 0,
    gateway TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_messages (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    tools_json TEXT NOT NULL DEFAULT '[]',
    proposal_ids_json TEXT NOT NULL DEFAULT '[]',
    error TEXT,
    model TEXT,
    created_at TEXT NOT NULL
);

-- 1. Widen ai_providers to support multi-vendor dynamic adapters, custom encrypted headers,
--    timeouts, retries, rate/concurrency limits, and verification status.
CREATE TABLE ai_providers_v13 (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    provider_type TEXT NOT NULL,
    base_url TEXT NOT NULL,
    model TEXT NOT NULL,
    encrypted_api_key TEXT NOT NULL,
    proxy_mode TEXT NOT NULL CHECK (proxy_mode IN ('direct', 'global', 'custom')) DEFAULT 'global',
    encrypted_custom_proxy_url TEXT,
    is_default INTEGER NOT NULL DEFAULT 0,
    gateway TEXT,
    encrypted_headers TEXT,
    api_version TEXT,
    organization_id TEXT,
    project_id TEXT,
    region TEXT,
    timeout_secs INTEGER NOT NULL DEFAULT 120,
    max_retries INTEGER NOT NULL DEFAULT 2,
    concurrency_limit INTEGER NOT NULL DEFAULT 4,
    rate_limit_rpm INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_verified_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

INSERT INTO ai_providers_v13 (
    id, name, provider_type, base_url, model, encrypted_api_key, proxy_mode,
    encrypted_custom_proxy_url, is_default, gateway, created_at, updated_at
)
SELECT
    id, name,
    CASE WHEN gateway = 'nexus' THEN 'nexus' ELSE provider_type END,
    base_url, model, encrypted_api_key, proxy_mode,
    encrypted_custom_proxy_url, is_default, gateway, created_at, updated_at
FROM ai_providers;

DROP TABLE ai_providers;
ALTER TABLE ai_providers_v13 RENAME TO ai_providers;

-- 2. Model Registry (multi-model per provider instance)
CREATE TABLE IF NOT EXISTS ai_models (
    id TEXT PRIMARY KEY,
    provider_id TEXT NOT NULL REFERENCES ai_providers(id) ON DELETE CASCADE,
    model_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    context_window INTEGER,
    max_output_tokens INTEGER,
    max_image_count INTEGER,
    max_upload_size INTEGER,
    supported_mime_types_json TEXT NOT NULL DEFAULT '[]',
    supported_image_sizes_json TEXT NOT NULL DEFAULT '[]',
    supported_parameters_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    priority INTEGER NOT NULL DEFAULT 100,
    is_default INTEGER NOT NULL DEFAULT 0,
    starred INTEGER NOT NULL DEFAULT 0,
    last_verified_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(provider_id, model_id)
);
CREATE INDEX IF NOT EXISTS idx_ai_models_provider ON ai_models(provider_id, enabled, priority);

-- 3. Tri-state Model Capability Registry (4-level precedence)
CREATE TABLE IF NOT EXISTS ai_model_capabilities (
    model_pk TEXT NOT NULL REFERENCES ai_models(id) ON DELETE CASCADE,
    capability TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('supported', 'unsupported', 'unknown')) DEFAULT 'unknown',
    source TEXT NOT NULL CHECK (source IN ('manual_override', 'provider_metadata', 'verified_probe', 'builtin_catalog')) DEFAULT 'builtin_catalog',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (model_pk, capability)
);

-- 4. Versioned Model Pricing Snapshots (USD / CNY)
CREATE TABLE IF NOT EXISTS ai_model_prices (
    id TEXT PRIMARY KEY,
    model_pk TEXT NOT NULL REFERENCES ai_models(id) ON DELETE CASCADE,
    version INTEGER NOT NULL DEFAULT 1,
    input_price REAL NOT NULL DEFAULT 0,
    output_price REAL NOT NULL DEFAULT 0,
    cached_input_price REAL,
    image_price REAL,
    audio_price REAL,
    video_price REAL,
    currency TEXT NOT NULL CHECK (currency IN ('USD', 'CNY')) DEFAULT 'USD',
    effective_from TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_model_prices_lookup ON ai_model_prices(model_pk, version DESC);

-- 5. Unified AI Assets (external encrypted local storage or S3-compatible key)
CREATE TABLE IF NOT EXISTS ai_assets (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    session_id TEXT,
    message_id TEXT,
    kind TEXT NOT NULL CHECK (kind IN ('upload_image', 'generated_image', 'upload_file', 'generated_file', 'audio', 'video')),
    name TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    storage_backend TEXT NOT NULL DEFAULT 'local_encrypted',
    storage_key TEXT NOT NULL,
    width INTEGER,
    height INTEGER,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    expires_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_ai_assets_owner_created ON ai_assets(owner, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ai_assets_session ON ai_assets(session_id);

-- 6. Structured Multimodal Message Parts + Branching Metadata on ai_messages
ALTER TABLE ai_messages ADD COLUMN parent_message_id TEXT;
ALTER TABLE ai_messages ADD COLUMN branch_id TEXT;

CREATE TABLE IF NOT EXISTS ai_message_parts (
    id TEXT PRIMARY KEY,
    message_id TEXT NOT NULL REFERENCES ai_messages(id) ON DELETE CASCADE,
    idx INTEGER NOT NULL,
    part_type TEXT NOT NULL CHECK (part_type IN (
        'text', 'image', 'audio', 'video', 'file',
        'tool_call', 'tool_result', 'thinking_summary',
        'citation', 'chart', 'code', 'error'
    )),
    text_content TEXT,
    asset_id TEXT REFERENCES ai_assets(id) ON DELETE SET NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_message_parts_msg ON ai_message_parts(message_id, idx ASC);

-- 7. Async Image / Media Generation Tasks
CREATE TABLE IF NOT EXISTS ai_generation_tasks (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    session_id TEXT,
    provider_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    task_kind TEXT NOT NULL CHECK (task_kind IN ('text_to_image', 'image_to_image', 'image_edit')),
    prompt TEXT NOT NULL,
    revised_prompt TEXT,
    params_json TEXT NOT NULL DEFAULT '{}',
    source_asset_ids_json TEXT NOT NULL DEFAULT '[]',
    result_asset_ids_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'cancelled')) DEFAULT 'pending',
    error_code TEXT,
    error_message TEXT,
    cost REAL,
    currency TEXT NOT NULL DEFAULT 'USD',
    started_at TEXT,
    completed_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_gen_tasks_owner ON ai_generation_tasks(owner, created_at DESC);

-- 8. Unified Tool Registry & MCP Server Governance
CREATE TABLE IF NOT EXISTS ai_mcp_servers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    transport TEXT NOT NULL CHECK (transport IN ('http_sse', 'streamable_http')) DEFAULT 'streamable_http',
    base_url TEXT NOT NULL,
    encrypted_headers TEXT,
    enabled INTEGER NOT NULL DEFAULT 0,
    allowlisted_tools_json TEXT NOT NULL DEFAULT '[]',
    timeout_secs INTEGER NOT NULL DEFAULT 30,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('L0', 'L1', 'L2', 'L3')) DEFAULT 'L1',
    last_tested_at TEXT,
    last_status TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_tool_registry (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    module TEXT NOT NULL,
    description TEXT NOT NULL,
    schema_json TEXT NOT NULL DEFAULT '{}',
    risk_level TEXT NOT NULL CHECK (risk_level IN ('L0', 'L1', 'L2', 'L3')) DEFAULT 'L0',
    approval_policy TEXT NOT NULL CHECK (approval_policy IN ('auto', 'require_approval', 'disabled')) DEFAULT 'auto',
    required_mode TEXT NOT NULL DEFAULT 'basic_monitor',
    readonly INTEGER NOT NULL DEFAULT 1,
    parallel_safe INTEGER NOT NULL DEFAULT 1,
    timeout_secs INTEGER NOT NULL DEFAULT 45,
    max_calls INTEGER NOT NULL DEFAULT 40,
    max_output_bytes INTEGER NOT NULL DEFAULT 65536,
    enabled INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL DEFAULT 'builtin',
    mcp_server_id TEXT REFERENCES ai_mcp_servers(id) ON DELETE CASCADE,
    updated_at TEXT NOT NULL
);

-- 9. Multi-Scope Budget Policies & Atomic Concurrency Reservations
CREATE TABLE IF NOT EXISTS ai_budget_policies (
    id TEXT PRIMARY KEY,
    scope TEXT NOT NULL CHECK (scope IN ('request', 'task', 'session', 'daily', 'monthly', 'user', 'provider', 'model', 'image', 'global')),
    scope_id TEXT NOT NULL DEFAULT '*',
    max_input_tokens INTEGER,
    max_output_tokens INTEGER,
    max_total_tokens INTEGER,
    max_cost REAL,
    currency TEXT NOT NULL CHECK (currency IN ('USD', 'CNY')) DEFAULT 'USD',
    max_rounds INTEGER,
    max_tool_calls INTEGER,
    max_active_secs INTEGER,
    warn_thresholds_json TEXT NOT NULL DEFAULT '[50, 80, 90, 100]',
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_by TEXT,
    updated_at TEXT NOT NULL,
    UNIQUE(scope, scope_id)
);

CREATE TABLE IF NOT EXISTS ai_budget_reservations (
    id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL REFERENCES ai_budget_policies(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    reserved_tokens INTEGER NOT NULL DEFAULT 0,
    reserved_cost REAL NOT NULL DEFAULT 0,
    settled_tokens INTEGER NOT NULL DEFAULT 0,
    settled_cost REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK (status IN ('reserved', 'settled', 'released')) DEFAULT 'reserved',
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_ai_budget_res_active ON ai_budget_reservations(policy_id, status, created_at);

-- 10. Scenario Model Routing & Cross-Provider Delegation Rules
CREATE TABLE IF NOT EXISTS ai_model_routes (
    scenario TEXT PRIMARY KEY CHECK (scenario IN (
        'chat', 'ops', 'reasoning', 'coding', 'vision',
        'image_gen', 'image_edit', 'file_analysis', 'search', 'summary', 'embedding'
    )),
    strategy TEXT NOT NULL CHECK (strategy IN (
        'manual', 'auto', 'cost_first', 'performance_first', 'speed_first',
        'privacy_first', 'provider_pinned', 'failover', 'local_first'
    )) DEFAULT 'manual',
    primary_provider_id TEXT,
    primary_model_id TEXT,
    fallback_json TEXT NOT NULL DEFAULT '[]',
    allow_cross_provider INTEGER NOT NULL DEFAULT 0,
    sensitivity_max TEXT NOT NULL CHECK (sensitivity_max IN ('public', 'internal', 'restricted')) DEFAULT 'internal',
    updated_by TEXT,
    updated_at TEXT NOT NULL
);

-- 11. Versioned Prompt Template Management Center
CREATE TABLE IF NOT EXISTS ai_prompt_templates (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL CHECK (category IN (
        'global_system', 'ops_agent', 'general_chat', 'image_gen',
        'image_analysis', 'log_analysis', 'troubleshooting', 'coding', 'custom'
    )),
    content TEXT NOT NULL,
    variables_json TEXT NOT NULL DEFAULT '[]',
    version INTEGER NOT NULL DEFAULT 1,
    is_active INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(slug, version)
);
CREATE INDEX IF NOT EXISTS idx_ai_prompts_slug ON ai_prompt_templates(slug, is_active, version DESC);

-- 12. Structured Request Telemetry Logs (zero secrets)
CREATE TABLE IF NOT EXISTS ai_request_logs (
    id TEXT PRIMARY KEY,
    trace_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    session_id TEXT,
    task_id TEXT,
    provider_id TEXT,
    provider_type TEXT NOT NULL,
    model_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    status TEXT NOT NULL,
    error_code TEXT,
    http_status INTEGER,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cached_tokens INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
    cost REAL,
    currency TEXT NOT NULL DEFAULT 'USD',
    ttft_ms INTEGER,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_req_logs_actor_time ON ai_request_logs(actor, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ai_req_logs_trace ON ai_request_logs(trace_id);

-- 13. Editable User Preferences & Non-Sensitive Long-Term Memory
CREATE TABLE IF NOT EXISTS ai_user_preferences (
    username TEXT PRIMARY KEY,
    preferred_provider_id TEXT,
    preferred_model_id TEXT,
    language TEXT NOT NULL DEFAULT 'zh',
    currency TEXT NOT NULL CHECK (currency IN ('USD', 'CNY')) DEFAULT 'USD',
    memory_enabled INTEGER NOT NULL DEFAULT 1,
    memory_items_json TEXT NOT NULL DEFAULT '[]',
    custom_settings_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

-- 14. Extend ai_usage_records with trace, currency, TTFT & price snapshot
ALTER TABLE ai_usage_records ADD COLUMN currency TEXT NOT NULL DEFAULT 'USD';
ALTER TABLE ai_usage_records ADD COLUMN price_snapshot_json TEXT;
ALTER TABLE ai_usage_records ADD COLUMN trace_id TEXT;
ALTER TABLE ai_usage_records ADD COLUMN ttft_ms INTEGER;

-- Seed sensible default task budget policy (higher 640K total / 512K input so multi-turn ops
-- diagnostics never hit false-positive exhaustion, while staying fully user-configurable!)
INSERT OR IGNORE INTO ai_budget_policies (
    id, scope, scope_id, max_input_tokens, max_output_tokens, max_total_tokens,
    max_cost, currency, max_rounds, max_tool_calls, max_active_secs,
    warn_thresholds_json, enabled, updated_by, updated_at
) VALUES (
    'default-task-policy', 'task', '*', 512000, 128000, 640000,
    NULL, 'USD', 24, 64, 1800,
    '[50, 80, 90, 100]', 1, 'system', CURRENT_TIMESTAMP
);
