# OpsLink AI Copilot 2.0 & Terminal AI — Implementation Plan & Delivery Record (`v2.0.0`)

> Status: **ALL STAGES IMPLEMENTED & AUTOMATED-VERIFIED (`v2.0.0`, 52/52 tests passing)**.

## Delivered Scope by Stage

### Phase 0 — Source Audit & Baseline Documentation (DONE)
- Audited all backend (`src/`) and frontend (`web/src/`) modules, isolated the root cause of `"Bad request: 预算耗尽，停止调用及操作"`, and authored baseline architecture & rollback plans.

### Upgrade 1 — Terminal Right-Side AI Co-Pilot & Live PTY Bridge (DONE)
- **Backend**:
  - `src/ssh/collab_terminal.rs`: Extended `CollabTerminalHub` with `register_with_input`, `set_control`, `send_input` (strictly checking `owner_username`, `host_id`, and `require_ai_control`), `is_control_enabled`, `read_owner_tail`, and instant cleanup on `clear_for_host` / `clear_all` (Vault lock).
  - `src/api/terminal.rs`: Added `POST /api/v1/terminals/{id}/control`, `POST /api/v1/terminals/{id}/send`, `GET /api/v1/terminals/{id}/tail`, plus WS `ai_control` / `control_state` messages and live PTY write bridge.
  - `src/ai/ssh_profiles.rs` & `src/api/engine.rs`: Added `terminal_send_input` tool bound to `(owner, host_id, terminal_id)` with mandatory `control_enabled == true` enforcement and audit logging.
- **Frontend**:
  - `web/src/components/TerminalAiDrawer.tsx`: Docked resizable right-side AI drawer (300–680px) with per-tab session isolation, live redacted screen tail monitor, quick diagnostics, 1-click Insert & Run buttons, opt-in **AI 接管终端** toggle, and emergency stop/revoke.
  - `web/src/components/TerminalPane.tsx`, `web/src/components/TerminalWorkspace.tsx`, `web/src/components/RichMessage.tsx`: Wired terminal meta callbacks, WS control messages, direct PTY command injection, and code-block Insert/Run buttons.

### Upgrade 2 — OpsLink AI Copilot 2.0 Unified Gateway & UI (DONE)
- **Database (`src/db/v13.sql`, `src/db/mod.rs`, `src/db/models.rs`)**:
  - Transactional non-destructive `ai_providers` widening (21 vendor types + encrypted custom headers + timeout/retry/concurrency/rate limits) + 13 new tables (`ai_models`, `ai_model_capabilities`, `ai_model_prices`, `ai_assets`, `ai_message_parts`, `ai_generation_tasks`, `ai_tool_registry`, `ai_mcp_servers`, `ai_budget_policies`, `ai_budget_reservations`, `ai_model_routes`, `ai_prompt_templates`, `ai_request_logs`, `ai_user_preferences`).
- **Gateway Core (`src/ai/gateway/*`)**:
  - `mod.rs`: 10 structured `GatewayErrorCode`s, 24 `ALL_CAPABILITIES`, tri-state `CapabilityState`, 4-tier `CapabilitySource`, `ContentPart`, `GatewayTurnOptions`.
  - `ssrf.rs`: Outbound SSRF validator + admin LAN allowlist (`169.254.169.254` & cloud metadata permanently un-allowlistable).
  - `catalog.rs`: 21-vendor catalog & conservative built-in model capability specs.
  - `adapters.rs`: Native Anthropic Claude SSE (thinking + tool_use), DeepSeek `reasoning_content`, Ollama native `/api/tags` + `/api/chat` NDJSON, OpenAI/Gemini/OpenAI-Compat/Nexus integration.
  - `registry.rs`: Persistent `ai_models`, 4-tier capability resolution, versioned USD/CNY pricing snapshots, real model `context_window` lookup.
  - `assets.rs`: Vault AES-256-GCM encrypted `<data_dir>/assets/<uuid>.enc`, magic-byte verification, oversize limits, cross-user isolation.
  - `images.rs`: Async image generation & edit worker (`pending`/`running`/`succeeded`/`failed`/`cancelled`) for OpenAI Images, Gemini Native/Imagen, and compatible APIs.
  - `budgets.rs`: Atomic SQLite `reserve_turn_budget` / `settle_reservation` / `release_reservation`, 50/80/90/100% alerts, structured diagnostic errors.
  - `router.rs`: 11 scenarios × 9 routing strategies + explicit `allow_cross_provider` delegation (enforced on `generate_image` tool).
  - `mcp.rs`: Remote HTTP/SSE MCP server management (`stdio` blocked, SSRF enforced, JSON-RPC `tools/list` discovery, namespaced `require_approval` registration).
  - `prompts.rs`: Versioned prompt templates (publish + restore) & secret-scrubbed user preferences / long-term memory.
- **API Controllers (`src/api/gateway.rs`, `src/api/mod.rs`, `src/api/engine.rs`, `src/api/ai.rs`, `src/api/routing.rs`)**:
  - Wired all 25+ Copilot 2.0 endpoints, engine integration, `generate_image` tool, `ai_request_logs` telemetry, and session compaction/branching.
- **Frontend UI (`web/src/components/*`)**:
  - `ModelSwitcher.tsx`, `ImageStudio.tsx`, `AiAdminCenter.tsx` (9 tabs), upgraded `AiWorkspace.tsx`, `AiSettingsModal.tsx` (21 presets), `Sidebar.tsx`, `App.tsx`, `types/index.ts`, `lib/api.ts`.

## Verification & Deployment
- Backend: `52/52` automated tests passing (`cargo test -- --test-threads=2`), zero errors and zero new-module warnings under `cargo clippy --all-targets`.
- Frontend: `npm run typecheck && npm run build` passes with 0 errors.
- Packaging & Release: `v2.0.0` multi-arch Docker build (`linux/amd64`, `linux/arm64`) pushed to `utoptop/opslink:2.0.0` + `utoptop/opslink:latest`, cold DB backup on `r.aosn.de` prior to upgrade.
