# OpsLink AI Copilot 2.0 — Security & Threat Model (`v2.0.0`)

## 1. Core Security Invariants (Verified — Zero Regression)
- **Vault Isolation**: Master password → Argon2id KDF → in-memory AES-256-GCM key (`Zeroizing`), wiped on idle timeout or manual lock (`POST /api/v1/auth/lock`). All SSH credentials, provider API keys, custom proxy URLs, encrypted custom headers, and encrypted MCP headers use row-bound AAD.
- **No Plaintext Secrets**: API DTOs return `has_api_key` / `has_custom_headers` booleans only (`t2` verified). Tool outputs and terminal tails pass through `redact_sensitive` (`src/ai/redactor.rs`) before persistence or LLM ingestion (`t1` verified).
- **SSH Integrity**: Pure-Rust `russh` with TOFU known-host verification and mismatch blocking (`phase1` verified).
- **Per-User & Per-Host Isolation**: `ai_sessions.owner`, `ai_tasks.actor`, `DiagSessionManager(owner, host_id)`, `CollabTerminalHub(owner, host_id)`, `ai_assets.owner`, and `ai_host_permissions(username, host_id)` prevent cross-user and cross-host access (`phase4`, `t1`, `t3` verified).
- **L0/L1 Approval Enforcement**: Non-Turbo modes require explicit user approval (`propose_action` → `approval::prepare`) for host mutations; Turbo mode is strictly Admin opt-in per host.

---

## 2. Copilot 2.0 & Terminal AI Security Controls (Implemented & Tested)

| Control | Implementation | Automated Verification |
|---|---|---|
| **Terminal AI Live PTY Isolation** | `CollabTerminalHub` defaults `shared=false, control_enabled=false`. Zero buffering before opt-in. `terminal_send_input` enforces `require_ai_control=true` + `(owner, host_id, terminal_id)`. Toggle-off, WS close, host disconnect, or Vault lock immediately revokes control & wipes buffers. | `phase5::t1_terminal_ai_live_control_and_revocation` |
| **SSRF & Cloud Metadata Defense** | `src/ai/gateway/ssrf.rs` blocks loopback/RFC1918/link-local IPs by default. Local vendors (`ollama`, `vllm`, `lmstudio`) and remote MCP servers require explicit admin entries in `ai/security/lan-allowlist`. Cloud metadata endpoints (`169.254.169.254`, `169.254.0.0/16`, `fd00:ec2::254`) are **permanently blocked even if allowlisted**. | `ssrf::tests`, `phase5::t2`, `phase5::t4` |
| **Vault-Encrypted Assets & Magic-Byte Checks** | Uploaded/generated files are validated against real magic bytes (PNG/JPEG/WEBP/GIF/PDF/etc.), bounded by size limits, AES-256-GCM encrypted on disk at `<data_dir>/assets/<uuid>.enc`, and strictly owner-isolated on read & delete. | `phase5::t3_image_generation_assets_isolation_and_cross_provider_delegation` |
| **Remote MCP Governance** | `stdio` transport is rejected (`400 Bad Request`). Remote HTTP/SSE MCP servers pass SSRF validation. Discovered tools are namespaced `mcp__<id8>__<tool>` and default to `enabled = 0` + `approval_policy = 'require_approval'`. | `phase5::t4_budgets_concurrency_mcp_prompts_memory_compaction_and_branching` |
| **Cross-Provider Privacy Gate** | Calling `generate_image` on a non-image model (e.g. Anthropic Claude) returns `CAPABILITY_NOT_SUPPORTED` unless admin explicitly configured a scenario route with `allow_cross_provider = true`. | `phase5::t3` |
| **Atomic Concurrent Budget Guard** | `ai_budget_reservations` executes inside SQLite transactions so concurrent turns cannot overshoot user/session/global limits or double-charge on errors. | `phase5::t4` (10 parallel tasks vs 1000-token cap: 4 ok, 6 `USER_BUDGET_EXCEEDED`) |
| **Secret-Scrubbed Long-Term Memory** | `src/ai/gateway/prompts.rs` rejects storing API keys (`sk-*`), PEM private keys, passwords, Bearer tokens, or cookies in `ai_user_preferences`. | `phase5::t4` |
| **Telemetry Hygiene** | `ai_request_logs` records only token counts, latencies, status, error codes, and model metadata — never prompts, file bytes, or credentials. | `phase5::t4` |
