# OpsLink AI Copilot 2.0 & Terminal AI Co-Pilot — Production Architecture

> Last updated: 2026-12-18 (OpsLink `v2.0.0`, SQLite Schema `v13`, 52/52 automated tests passing)

## 1. System Architecture Overview

| Layer | Implementation in Repo (`v2.0.0`) | Key Files |
|---|---|---|
| **Backend Runtime** | Rust Edition 2024, `tokio` 1.45, `axum` 0.8 (REST + SSE + WebSocket), `reqwest` (rustls + socks + stream) | `Cargo.toml`, `src/main.rs`, `src/lib.rs`, `src/api/mod.rs` |
| **SSH / SFTP** | Pure-Rust async `russh` 0.66 + `russh-sftp`, multiplexed connection per host (`SshPool`), TOFU + fingerprint mismatch blocking, ProxyJump | `src/ssh/pool.rs`, `src/ssh/client.rs`, `src/ssh/diag_session.rs`, `src/sftp/mod.rs` |
| **Web Terminal + AI Bridge (Upgrade 1)** | `xterm.js` 6 + WebGL/Fit addons, WebSocket `/api/v1/ws/terminal/{host_id}`, split panes, docked resizable right-side **Terminal AI Co-Pilot Drawer**, live redacted stdout/stderr observation, opt-in **AI 接管终端** live PTY input channel (`mpsc::Sender<Bytes>`) | `src/ssh/collab_terminal.rs`, `src/api/terminal.rs`, `src/ai/ssh_profiles.rs`, `web/src/components/TerminalWorkspace.tsx`, `web/src/components/TerminalPane.tsx`, `web/src/components/TerminalAiDrawer.tsx` |
| **Unified AI Gateway (Upgrade 2)** | 21-vendor catalog, native adapters (OpenAI Responses/Chat/Images, Gemini REST v1beta + Native Image/Imagen, Anthropic Claude Messages SSE + Thinking + Tool Use, DeepSeek `reasoning_content`, Ollama native `/api/tags` & `/api/chat` NDJSON, OpenAI-Compatible, Nexus), persistent `ModelRegistry`, 24-capability tri-state `CapabilityRegistry`, versioned USD/CNY `PriceRegistry`, `ModelRouter` (11 scenarios × 9 strategies + cross-provider delegation), Vault-encrypted `/data/assets/` storage, async `ImageGenerationService`, atomic `BudgetService`, remote HTTP/SSE MCP governance, versioned Prompt Templates, Secret-Scrubbed Memory, Session Compaction & Branching, structured `ai_request_logs` | `src/ai/gateway/{mod,ssrf,catalog,adapters,registry,assets,images,budgets,router,mcp,prompts}.rs`, `src/api/gateway.rs`, `src/api/engine.rs`, `src/api/ai.rs`, `src/api/routing.rs` |
| **Database & Storage** | Bundled SQLite (`rusqlite`) in WAL mode, transactional versioned migrations `v1..v13` (43 tables total; `v13.sql` adds 13 Copilot 2.0 tables and non-destructively widens `ai_providers`) | `src/db/mod.rs`, `src/db/models.rs`, `src/db/v6.sql`..`v13.sql` |
| **Security & Vault** | Argon2id master KDF + AES-256-GCM envelope encryption + `zeroize`, HttpOnly session cookie + RBAC (`admin`/`approver`/`viewer`) + TOTP MFA + SSRF guard with explicit LAN allowlist (cloud metadata `169.254.169.254` permanently blocked) | `src/security/vault.rs`, `src/security/auth.rs`, `src/security/identity.rs`, `src/ai/gateway/ssrf.rs`, `src/ai/redactor.rs` |
| **Frontend & Packaging** | React 19 + TypeScript + Vite 8 + Tailwind CSS v4 + Lucide + CodeMirror + Mermaid + KaTeX + Highlight.js; embedded in single Rust binary via `rust-embed`; multi-arch `linux/amd64` + `linux/arm64` distroless Docker image (`utoptop/opslink:2.0.0`) | `web/src/App.tsx`, `web/src/components/{TerminalAiDrawer,ModelSwitcher,ImageStudio,AiAdminCenter,AiWorkspace,RichMessage,AiSettingsModal,Sidebar}.tsx`, `Dockerfile` |

---

## 2. Upgrade 1: Terminal Right-Side AI Co-Pilot & Live PTY Bridge

```
TerminalWorkspace.tsx
 ├── TerminalPane.tsx (xterm.js WS /api/v1/ws/terminal/{host_id})
 │    ├── Emits ready / share_state / control_state → TerminalLiveMeta
 │    └── Supports live command insert/run & WS {"type":"ai_control","enabled":bool}
 └── TerminalAiDrawer.tsx (resizable 300–680px right drawer, per-tab chat state)
      ├── Live redacted screen tail monitor (GET /api/v1/terminals/{id}/tail)
      ├── Quick diagnostics ("分析最近报错" / "检查资源占用" / "检查端口进程" / "解释最后输出")
      ├── 1-click Insert & Run buttons on every code block (POST /api/v1/terminals/{id}/send)
      ├── Opt-in "AI 接管终端" toggle (POST /api/v1/terminals/{id}/control) + Emergency Stop
      └── SSE chat bound to (host_id, terminal_id) with authorized `read_shared_terminal` + `terminal_send_input` tools
```

**Security Invariants Verified (`t1_terminal_ai_live_control_and_revocation`)**:
- `shared` and `control_enabled` both default to `false`; zero terminal output is buffered before opt-in.
- All buffered output strips ANSI escape sequences and runs through `redact_sensitive` before storage or LLM visibility.
- `terminal_send_input` enforces `require_ai_control = true` and strict `(owner_username, host_id, terminal_id)` scoping.
- Toggling off, closing the WebSocket, disconnecting the host, or locking the Vault (`POST /api/v1/auth/lock`) immediately revokes `control_enabled`, drops the PTY `mpsc::Sender<Bytes>`, and clears all buffered output.

---

## 3. Upgrade 2: OpsLink AI Copilot 2.0 Unified Gateway

```
Frontend (React 19 + TypeScript)
 ├── TerminalWorkspace (+ Docked TerminalAiDrawer)
 ├── AiWorkspace 2.0 (ModelSwitcher, Live Context % Bar, Compact/Branch, Thinking/Search/Cache Toggles,
 │                    Encrypted Asset Upload, Collapsible Reasoning Summary, Inline Generated Images,
 │                    Budget Alert Banner, Structured Diagnostic Error Cards)
 ├── ImageStudio (Text-to-Image, Image-to-Image / Edit, Real Async Statuses, Cancel, Gallery + Asset Library)
 └── AiAdminCenter (9 Tabs: Overview, Providers, Models & Capabilities, Routing, Budgets, Tools & MCP,
                    Prompts, Request Logs, Security & Preferences)
          │  REST + SSE + WebSocket
          ▼
Axum API Layer (src/api/{mod,gateway,terminal,ai,engine,routing,usage,runs}.rs)
          │
          ▼
Unified AI Gateway (src/ai/gateway/*)
 ├── catalog.rs   — 21 vendor presets & conservative built-in model capability specs
 ├── adapters.rs  — Native Anthropic Claude SSE, DeepSeek reasoning_content, Ollama NDJSON,
 │                  OpenAI Responses/Chat/Images, Gemini v1beta/Native Image/Imagen, OpenAI-Compat, Nexus
 ├── registry.rs  — Persistent ai_models, 24 tri-state capabilities (4-tier precedence), versioned USD/CNY pricing
 ├── router.rs    — 11 scenarios × 9 routing strategies + explicit `allow_cross_provider` delegation
 ├── assets.rs    — Vault AES-256-GCM encrypted `<data_dir>/assets/<uuid>.enc`, magic-byte check, owner isolation
 ├── images.rs    — Async task queue (`pending`/`running`/`succeeded`/`failed`/`cancelled`), OpenAI + Gemini + Compat
 ├── budgets.rs   — Multi-scope atomic SQLite reservations (`reserve`→`settle`→`release`), 50/80/90/100% alerts
 ├── mcp.rs       — Remote HTTP/SSE MCP governance (`stdio` blocked, SSRF enforced, namespaced `require_approval`)
 ├── prompts.rs   — Versioned prompt templates (publish + restore) & secret-scrubbed long-term memory
 └── ssrf.rs      — Private/loopback/RFC1918 block by default + admin LAN allowlist + permanent metadata block
```

---

## 4. Root-Cause Fix for `Bad request: 预算耗尽，停止调用及操作`

- **Previous Root Cause (v0.12.0)**: `src/api/engine.rs` hardcoded low env-only limits (`128k` cumulative input, `32k` output, `32,768` context clamp) and collapsed every token/cost/step breach into one generic opaque string (`"预算耗尽，停止调用及操作"`) with no concurrency reservation and no UI settings.
- **v2.0.0 Solution**:
  1. Raised safe default per-task limits (`512k` input / `128k` output / `640k` total) and dynamically bound each model's true `context_window` from `ModelRegistry` (e.g. `1,047,576` tokens for `gpt-4.1` instead of clamping at `32,768`).
  2. Replaced opaque error strings with 10 typed `GatewayErrorCode` values (`TASK_BUDGET_EXCEEDED`, `SESSION_BUDGET_EXCEEDED`, `USER_BUDGET_EXCEEDED`, `GLOBAL_BUDGET_EXCEEDED`, `PROVIDER_QUOTA_EXCEEDED`, `PROVIDER_RATE_LIMITED`, `CONTEXT_LENGTH_EXCEEDED`, `MAX_AGENT_STEPS_EXCEEDED`, `MODEL_NOT_AVAILABLE`, `CAPABILITY_NOT_SUPPORTED`) carrying `{ scope, metric, used, limit, remaining, currency, resettable, reset_at, settings_path, admin_hint }`.
  3. Implemented atomic transactional `ai_budget_reservations` (`reserve_turn_budget` → `settle_reservation` / `release_reservation`) preventing parallel request overshoot (`t4` verified 10 concurrent reservations of 250 tokens against a 1000-token cap: exactly 4 succeed, 6 return `USER_BUDGET_EXCEEDED`).
  4. Emits real-time `budget_alert` SSE banners at 50/80/90/100% utilization and links error cards straight to **AI 管理中心 → 预算与配额** (`ai_admin:budgets`).
