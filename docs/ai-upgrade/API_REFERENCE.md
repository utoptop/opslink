# OpsLink AI Copilot 2.0 — API Reference (`v2.0.0`)

## 2.1.0 changes

See [Copilot API](../../COPILOT_API.md) for image turns, scoped terminal access and maintenance policies. The standalone image page has been removed. Image APIs remain available.

All routes below are mounted under `/api/v1` (`src/api/mod.rs`) and require authenticated + unlocked Vault cookies (`UnlockedAuth`) unless explicitly noted (`/health`, `/auth/*`).

## 1. Backward-Compatible Existing Endpoints (v0.12.0 — Retained 100%)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/health` | Service health & version (`{"status":"ok","service":"aegis-ssh","version":"2.0.0"}`) |
| `GET/PUT` | `/api/v1/ai/settings` | Global proxy settings (Vault-encrypted) |
| `POST` | `/api/v1/ai/proxy/test` | Proxy connectivity & latency test |
| `POST` | `/api/v1/ai/proxy/subscription` | Shadowsocks (`ss://`) subscription parser |
| `GET/PUT` | `/api/v1/ai/routes` | Legacy fallback/balance provider route group |
| `GET/POST` | `/api/v1/ai/providers` | List / create multi-instance AI providers (now supports 21 vendor types + encrypted `custom_headers`, `api_version`, `organization_id`, `project_id`, `region`, rate/retry/timeout limits) |
| `PUT/DELETE` | `/api/v1/ai/providers/{id}` | Update / delete AI provider |
| `POST` | `/api/v1/ai/providers/{id}/test` | Provider connectivity check (enforces SSRF/LAN allowlist for local vendors) |
| `POST` | `/api/v1/ai/models/discover` | Live model discovery from upstream API |
| `GET/POST` | `/api/v1/ai/sessions` | List / create chat sessions |
| `GET/PUT/DELETE` | `/api/v1/ai/sessions/{id}` | Get / update / delete chat session |
| `POST` | `/api/v1/ai/sessions/{id}/stop` | Cancel active streaming task |
| `POST` | `/api/v1/ai/chat` | SSE streaming Copilot chat (extended with `model_override`, `terminal_id`, `asset_ids`, `enable_thinking`, `enable_web_search`, `enable_prompt_caching`, `reasoning_effort`) |
| `GET` | `/api/v1/ai/files/{id}` | Download legacy encrypted attachment |
| `GET/PUT` | `/api/v1/ai/permissions` | Per-user × per-host AI mode (`basic_monitor`/`deep_diagnostic`/`collab_terminal`/`turbo`) |
| `GET` | `/api/v1/ai/copilot/status` | Live host SSH status, mode, authorized tools, diag sessions, task progress, denials |
| `DELETE` | `/api/v1/ai/ssh-sessions/{session_id}` | Close controlled SSH diagnostic session |
| `GET` | `/api/v1/ai/proposals` | List L1 action proposals |
| `POST` | `/api/v1/ai/proposals/{id}/approve` | Confirm & stream-execute L1 proposal |
| `POST` | `/api/v1/ai/proposals/{id}/reject` | Reject L1 proposal |
| `GET` | `/api/v1/ai/usage` | Token & estimated cost dashboard |
| `GET` | `/api/v1/ai/tasks`, `/api/v1/ai/tasks/{id}/events` | Task status & SSE replay |
| `GET` | `/api/v1/terminals/shared` | List active terminals & sharing/control state |
| `POST` | `/api/v1/terminals/{terminal_id}/share` | Toggle read-only terminal sharing |
| `WS` | `/api/v1/ws/terminal/{host_id}` | Interactive PTY terminal WebSocket (adds `{"type":"ai_control","enabled":bool}` and `control_state` ack) |

---

## 2. Upgrade 1 — Terminal AI Co-Pilot Bridge Endpoints

| Method | Path | Request / Query | Response |
|---|---|---|---|
| `POST` | `/api/v1/terminals/{terminal_id}/control` | `{"enabled": bool}` | `{"terminal": SharedTerminalMeta}` — Enables/revokes opt-in AI live PTY control (owner-bound, audited; enabling auto-enables redacted sharing) |
| `POST` | `/api/v1/terminals/{terminal_id}/send` | `{"data": string, "execute": bool}` (`command` alias accepted) | `{"ok": true, "terminal": SharedTerminalMeta}` — Human 1-click command insert/run into active PTY |
| `GET` | `/api/v1/terminals/{terminal_id}/tail` | `?lines=120` (`tail_lines` alias accepted, clamped `10..300`) | `{"terminal": SharedTerminalExcerpt}` — Owner's live ANSI-stripped, secret-redacted terminal output tail |

---

## 3. Upgrade 2 — Copilot 2.0 Unified Gateway Endpoints

### Catalog, Model Registry, Capabilities & Pricing
| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/ai/gateway/catalog` | Returns `{ providers (21), capabilities (24), scenarios (11), strategies (9) }` |
| `GET` | `/api/v1/ai/models` | List registered models (`?provider_id=...`) with resolved 24-capability map & active versioned price |
| `POST` | `/api/v1/ai/models` | Upsert model (`provider_id`, `model_id`, `display_name`, `context_window`, `max_output_tokens`, `starred`, etc.) → `{ id, ok }` |
| `PUT` | `/api/v1/ai/models/{id}` | Update model metadata, `enabled`, `priority`, `is_default`, `starred` |
| `DELETE` | `/api/v1/ai/models/{id}` | Delete model record |
| `PUT` | `/api/v1/ai/models/{id}/capabilities` | Admin manual capability override (`{"capabilities": {"vision": "supported", ...}}`) |
| `PUT` | `/api/v1/ai/models/{id}/pricing` | Create next versioned price snapshot (`input_price`, `output_price`, `cached_input_price`, `image_price`, `audio_price`, `video_price`, `currency: "USD"|"CNY"`) |
| `POST` | `/api/v1/ai/providers/{id}/sync-models` | Discover upstream models and bulk-upsert into `ai_models` → `{ ok, provider_id, synced_count, verified_at }` |

### Encrypted Multimodal Assets & Async Image Studio
| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/v1/ai/assets` | Upload base64 JSON asset (`{ name, mime_type, data_base64, kind?, session_id? }`, 24 MB body cap, magic-byte validated, AES-256-GCM encrypted to `<data_dir>/assets/<uuid>.enc`) → `201 { asset, text_preview }` |
| `GET` | `/api/v1/ai/assets` | List owner-scoped assets (`?kind=&limit=`) |
| `GET` | `/api/v1/ai/assets/{id}/content` | Owner-scoped decrypted raw binary download (strict cross-user rejection) |
| `DELETE` | `/api/v1/ai/assets/{id}` | Owner-scoped delete of DB record & `.enc` file |
| `POST` | `/api/v1/ai/images/tasks` | Create async image task (`text_to_image` / `image_to_image` / `image_edit`; optional `sync_wait: true`) → `201 { task }` |
| `GET` | `/api/v1/ai/images/tasks` | List owner's image generation tasks |
| `GET` | `/api/v1/ai/images/tasks/{id}` | Poll task status (`pending`/`running`/`succeeded`/`failed`/`cancelled`) + generated asset URLs |
| `POST` | `/api/v1/ai/images/tasks/{id}/cancel` | Cancel pending/running image task → `{ task }` |

### Budgets, Smart Routing, Tools, MCP, Prompts, Preferences, Security & Logs
| Method | Path | Purpose |
|---|---|---|
| `GET/PUT` | `/api/v1/ai/budgets` | List / upsert multi-scope budget policies (`task`/`session`/`daily`/`monthly`/`user`/`provider`/`model`/`global`, `warn_thresholds`, `currency`) |
| `GET/PUT` | `/api/v1/ai/routing/scenarios` | List / configure 11 scenario routes × 9 strategies + explicit `allow_cross_provider` delegation |
| `GET` | `/api/v1/ai/tools` | Unified tool registry (built-in L0/L1/Terminal/Image tools + namespaced remote MCP tools) |
| `GET/POST` | `/api/v1/ai/mcp/servers` | List / create remote HTTP/SSE MCP server (`stdio` rejected with `400`; SSRF validated) |
| `PUT/DELETE` | `/api/v1/ai/mcp/servers/{id}` | Update / delete MCP server |
| `POST` | `/api/v1/ai/mcp/servers/{id}/test` | Execute JSON-RPC `tools/list` discovery and register namespaced `mcp__<id8>__<tool>` entries (`enabled=0`, `approval_policy='require_approval'`) |
| `GET/POST` | `/api/v1/ai/prompts` | List built-in + custom versioned prompt templates / publish new auto-incremented version |
| `POST` | `/api/v1/ai/prompts/{id}/restore` | Restore any historical prompt version as active → `{ restored }` |
| `GET/PUT` | `/api/v1/ai/preferences` | Read / save user preferences (`currency`, `language`, `preferred_provider_id`, `preferred_model_id`) & secret-scrubbed long-term memory |
| `GET/PUT` | `/api/v1/ai/security/lan-allowlist` | Read / update admin LAN allowlist (`{ policy: { entries: string[] } }` / `PUT { entries }`); cloud metadata `169.254.169.254` permanently blocked |
| `GET` | `/api/v1/ai/request-logs` | Structured per-request telemetry (`trace_id`, `provider_type`, `model_id`, `status`, `error_code`, `input_tokens`, `output_tokens`, `cached_tokens`, `reasoning_tokens`, `cost`, `ttft_ms`, `duration_ms`) |
| `POST` | `/api/v1/ai/sessions/{id}/compact` | Compact older conversation turns while preserving safety & recent turns → `{ ok, compacted_messages, remaining_messages }` |
| `POST` | `/api/v1/ai/sessions/{id}/branch` | Fork a new session up to `from_message_id` → `201 { session_id, copied_messages, created_at }` |

---

## 4. Standard Structured Error Codes & SSE Events

- **10 Structured `GatewayErrorCode`s**: `TASK_BUDGET_EXCEEDED`, `SESSION_BUDGET_EXCEEDED`, `USER_BUDGET_EXCEEDED`, `GLOBAL_BUDGET_EXCEEDED`, `PROVIDER_QUOTA_EXCEEDED`, `PROVIDER_RATE_LIMITED`, `CONTEXT_LENGTH_EXCEEDED`, `MAX_AGENT_STEPS_EXCEEDED`, `MODEL_NOT_AVAILABLE`, `CAPABILITY_NOT_SUPPORTED`.
- **SSE Events Emitted by `/api/v1/ai/chat`**: `session`, `route`, `usage`, `text`, `reasoning_summary_delta`, `tool_start`, `tool_result`, `proposal`, `image_generation_start`, `image_generation_complete`, `file_created`, `budget_alert`, `error`, `done`.
