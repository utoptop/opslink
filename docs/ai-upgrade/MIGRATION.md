# OpsLink AI Copilot 2.0 — Database Schema & Migration Guide (`v13`)

## v14

The 2.1.0 migration adds `maintenance_claims` and two indexes. Each incident and severity can be claimed once. A new installation starts with proactive maintenance disabled. See [upgrade and restore](../../UPGRADE.md) for the verified v13 path.

## 1. Existing Schema (v1 – v12, 30 Tables — 100% Preserved)

| Domain | Existing Tables (Untouched / Non-Destructively Extended) |
|---|---|
| Migrations & Auth | `schema_migrations`, `vault_meta`, `sessions`, `users`, `identities`, `recovery_codes` |
| Hosts & Ops | `hosts`, `known_hosts`, `snippets`, `collectors`, `agents`, `jobs`, `settings`, `runbooks`, `reviews`, `audit_logs` |
| Monitoring | `host_metrics`, `hourly`, `monitor_incidents`, `alerts_sent` |
| AI Core | `ai_settings`, `ai_providers` (widened in v13), `ai_sessions`, `ai_messages`, `ai_files`, `ai_tasks`, `ai_task_events`, `ai_event_outbox`, `ai_evidence`, `ai_usage_records`, `ai_action_proposals`, `ai_action_executions`, `ai_host_permissions`, `route_stats` |

---

## 2. Schema Migration `v13` (`src/db/v13.sql`, Applied Atomically in `src/db/mod.rs`)

All Copilot 2.0 schema changes are consolidated into a single atomic transactional migration (`v13.sql`, applied automatically on startup when `schema_migrations.version < 13`):

1. **Non-Destructive `ai_providers` Rebuild**:
   - Removes the legacy `CHECK (provider_type IN ('gemini', 'openai'))` constraint so all 21 vendor types (`openai`, `gemini`, `anthropic`, `deepseek`, `openai_compatible`, `ollama`, `nexus`, `qwen`, `glm`, `moonshot`, `doubao`, `xai`, `mistral`, `openrouter`, `azure_openai`, `bedrock`, `lmstudio`, `vllm`, `siliconflow`, `newapi`, `oneapi`) are persisted natively.
   - Adds columns: `encrypted_custom_headers`, `api_version`, `organization_id`, `project_id`, `region`, `timeout_secs`, `max_retries`, `concurrency_limit`, `rate_limit_rpm`, `enabled`, `last_verified_at`, `last_error`.
   - Copies **every existing row** verbatim, preserving all `id`s, `encrypted_api_key`s, `encrypted_proxy_url`s, and `gateway='nexus'` bindings (converting legacy `gateway='nexus'` rows cleanly while maintaining full backward compatibility).
2. **13 New Copilot 2.0 Tables**:
   - `ai_models` — Persistent model catalog per provider (`context_window`, `max_output_tokens`, `starred`, `priority`, `enabled`, `is_default`, `last_verified_at`).
   - `ai_model_capabilities` — 24 tri-state capabilities with 4-tier `source` provenance.
   - `ai_model_prices` — Append-only versioned `USD`/`CNY` pricing snapshots.
   - `ai_assets` — Metadata for Vault AES-256-GCM encrypted binary assets stored on disk at `<data_dir>/assets/<uuid>.enc` (keeps `aegis.db` compact).
   - `ai_message_parts` — Structured multimodal content parts linked to `ai_messages`.
   - `ai_generation_tasks` — Async image generation/editing lifecycle (`pending`/`running`/`succeeded`/`failed`/`cancelled`) + generated asset IDs.
   - `ai_tool_registry` — Unified metadata for internal ops/terminal/image tools & remote MCP tools.
   - `ai_mcp_servers` — Remote HTTP/SSE MCP server definitions + Vault-encrypted headers + status.
   - `ai_budget_policies` — Multi-scope token/cost/round/tool/time limits + 50/80/90/100% alert thresholds.
   - `ai_budget_reservations` — Atomic concurrent quota reservations (`reserved`/`settled`/`released`).
   - `ai_model_routes` — 11 scenario routing rules × 9 strategies + `allow_cross_provider` authorization.
   - `ai_prompt_templates` — Versioned prompt templates (`slug`, `category`, `version`, `is_active`).
   - `ai_request_logs` — Structured telemetry (`trace_id`, `provider_type`, `model_id`, `status`, `error_code`, `input_tokens`, `output_tokens`, `cached_tokens`, `reasoning_tokens`, `cost`, `ttft_ms`, `duration_ms`).
   - `ai_user_preferences` — User display preferences & secret-scrubbed long-term memory JSON.

---

## 3. Automated Migration & Rollback Verification

- `tests/copilot_recovery.rs::upgrades_v8_and_rolls_back_entire_migration_on_sql_failure` **PASS**: proves a legacy `v8` database upgrades cleanly through `v9 → v10 → v11 → v12 → v13` AND rolls back cleanly if any SQL statement fails.
- **Production Rollback Protocol (`r.aosn.de:/A/service-run/opslink`)**:
  1. `docker compose stop opslink`
  2. `rm -f ./data/aegis.db-wal ./data/aegis.db-shm`
  3. `cp ./backups/aegis.db.bak.v12.<TIMESTAMP> ./data/aegis.db`
  4. `docker tag utoptop/opslink:rollback-0.12.0 utoptop/opslink:latest` (or pin image tag in `compose.yml`)
  5. `docker compose up -d`
