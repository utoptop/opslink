# OpsLink AI Copilot 2.0 — Test & Verification Report (`v2.0.0`)

> **Verification Honesty Policy**: Mock/Contract tests (local HTTP mock servers exercising real Rust HTTP/SSE/NDJSON/SQLite/Vault code paths) are explicitly marked **Mock/Contract**. Live upstream vendor tests are ONLY marked **Live-Verified** when run against a real vendor API endpoint.

## 1. Automated Verification Summary (`v2.0.0`, 2026-12-18)

| Suite | Result | Verification Type | Coverage |
|---|---|---|---|
| Frontend `npm run typecheck && npm run build` | **PASS (0 errors)** | Static + Production Build | React 19 + TS + Vite 8 (`TerminalAiDrawer`, `ModelSwitcher`, `ImageStudio`, `AiAdminCenter`, `AiWorkspace`, `RichMessage`, `AiSettingsModal`) |
| `cargo clippy --all-targets` | **PASS (0 errors, 0 new warnings)** | Static Analysis | Full crate + all integration test targets |
| `src/lib.rs` unit tests | **30 / 30 PASS** | Unit | Vault, RBAC, permissions, allowlist, 14 SSH profiles, collab terminal, SSRF/LAN allowlist, Shadowsocks, meter, context, redactor |
| `tests/copilot_recovery.rs` | **2 / 2 PASS** | Integration / Migration | Legacy `v8 → v13` transactional migration, SQL failure rollback, crash recovery |
| `tests/opslink_upgrade.rs` | **5 / 5 PASS** | Integration | Alerts, encrypted files, history windows, vault idle rules |
| `tests/phase1_integration.rs` | **2 / 2 PASS** | Integration | Vault, TOFU, russh multiplexing, ProxyJump, WS PTY |
| `tests/phase2_integration.rs` | **2 / 2 PASS** | Integration | SFTP reuse, cross-host transfer, monitor WS, Docker |
| `tests/phase3_integration.rs` | **4 / 4 PASS** | Mock/Contract | Proxy, Gemini/OpenAI SSE, reasoning_effort fallback, L0/L1 approval, Shadowsocks 2022/AEAD |
| `tests/phase4_copilot_ssh_diagnostics.rs` | **3 / 3 PASS** | Mock/Contract | `dm` HAProxy 10-step autonomous diagnosis, permission denial, isolation, collab terminal, Turbo autonomous execution, `systemctl list-timers --all` |
| `tests/phase5_copilot_2_0.rs` | **4 / 4 PASS** | Mock/Contract + Security | `t1` Terminal AI Live PTY Control & Revocation; `t2` 21-Vendor Catalog, Anthropic Claude SSE, DeepSeek `reasoning_content`, Ollama NDJSON & SSRF/Metadata Block; `t3` OpenAI & Gemini Image Gen, Encrypted Disk Assets, Magic-Byte Check, Cross-User Isolation, `CAPABILITY_NOT_SUPPORTED` & Cross-Provider Delegation; `t4` Concurrent Atomic Budget Reservations (10 parallel tasks), Capabilities/Versioned Pricing, Remote MCP Governance, Versioned Prompts, Secret-Scrubbed Memory, Compaction/Branching & `ai_request_logs` |
| **Total Automated Suite** | **52 / 52 PASS** | **0 failed, 0 ignored** | Full regression + Copilot 2.0 + Upgrade 1 |

---

## 2. Explicit Mock/Contract vs. Live-Vendor Verification Matrix

| Capability / Vendor | Local Mock/Contract Test | Live Upstream Vendor API | Notes |
|---|---|---|---|
| **Terminal AI Co-Pilot & Live PTY Bridge** | **PASS** (`phase5::t1`) | Ready on live SSH hosts after deploy | Verified opt-in control, ANSI strip + secret redaction, `terminal_send_input`, cross-user block, Vault-lock auto-revoke |
| **OpenAI Chat / Responses / Images** | **PASS** (`phase3`, `phase5::t1,t3,t4`) | Not re-run in this session (no live API key used) | Real wire formats tested against local HTTP mock server |
| **Google Gemini Chat / Native Image** | **PASS** (`phase3`, `phase5::t3`) | Not re-run in this session | Real `/v1beta` SSE + `inlineData` image response tested |
| **Anthropic Claude Messages SSE + Thinking + Tool Use** | **PASS** (`phase5::t2,t3`) | Not run against live `api.anthropic.com` | Verified `x-api-key`, `anthropic-version`, encrypted custom headers, `thinking_delta`, `tool_use`, truthful `CAPABILITY_NOT_SUPPORTED` for images |
| **DeepSeek `reasoning_content` SSE** | **PASS** (`phase5::t2`) | Not run against live `api.deepseek.com` | Verified `reasoning_content` → `reasoning_summary_delta` stream mapping |
| **Ollama Native `/api/tags` + `/api/chat` NDJSON** | **PASS** (`phase5::t2`) | Not run against external Ollama daemon | Verified SSRF block before allowlist, permanent metadata block, sync + NDJSON streaming after allowlist |
| **Nexus AI Gateway** | **PASS** (`lib`, `phase3`) | Previously Live-Verified (`v0.10.0+`) | Existing credentials & rows preserved through v13 migration |
| **14 Extended Presets (Qwen/GLM/Kimi/Doubao/xAI/Mistral/OpenRouter/Azure/Bedrock/LM Studio/vLLM/SiliconFlow/NewAPI/OneAPI)** | Catalog & OpenAI-compat routing verified | **Not Live-Verified** (no live vendor keys configured) | Available in UI catalog with accurate `openai_compatible` / config flags |
| **Production Deployment Smoke Test (`https://opslink.aosn.de`)** | — | Run during Step 6 production upgrade | Health (`v2.0.0`), auth-gated Copilot 2.0 routes (`401`), clean v13 migration logs, container health & memory budget |

---

## 3. Defects Caught & Fixed During Phase 5 Testing
1. Frontend `api.ts` route alignment for `/ai/gateway/catalog`, `/ai/models/{id}/pricing`, `/ai/tools`, `/ai/request-logs`, `/terminals/{id}/send` (`data`), and `/terminals/{id}/tail` (`lines` / `terminal`).
2. `AiAdminCenter.tsx` prompt template category dropdown aligned to backend enum (`ops_agent`, `global_system`, `troubleshooting`, `log_analysis`, `general_chat`, `image_gen`, `image_analysis`, `coding`, `custom`).
3. `src/api/engine.rs` `ai_request_logs` INSERT fixed to match exact `v13.sql` telemetry columns (`provider_type`, `cached_tokens`, `reasoning_tokens`, `ttft_ms`, `duration_ms`) with error propagation (`?`) instead of `let _ =`.
