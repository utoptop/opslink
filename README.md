<div align="center">

# OpsLink

**A lightweight, security-first, self-hosted SSH operations control plane, multi-cloud & GitHub API gateway, and AI-native infrastructure workbench — built in pure Rust.**

[![Release](https://img.shields.io/badge/release-v3.9.0-2563eb?style=flat-square)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-MIT-16a34a?style=flat-square)](Cargo.toml)
[![Rust](https://img.shields.io/badge/rust-2024%20edition-f97316?style=flat-square)](Cargo.toml)
[![Docker](https://img.shields.io/badge/docker-amd64%20%7C%20arm64-0284c7?style=flat-square)](https://hub.docker.com/r/utoptop/opslink)
[![Schema](https://img.shields.io/badge/schema-v33%20%7C%20SQLite%20%2F%20PG19-6366f1?style=flat-square)](src/db/v33.sql)

[Quick Start](#quick-start) · [Core Capabilities](#core-capabilities) · [AI & MCP Gateway](#ai-client--protocol-gateway) · [Security Model](#security-model) · [Configuration](#configuration) · [Changelog](CHANGELOG.md)

</div>

---

## Overview

> **OpsLink 3.9.0** adds [multiple private or public GitHub Apps](docs/control-plane/github.md) with schema 33. Existing registrations retain their original visibility and bindings. Upgrades from versions before schema 30 require OAuth clients to repeat consent. Keep the previous binary, back up the entire volume and key material, and test [upgrade and rollback](docs/control-plane/upgrade.md) before switching. Configure a backup key to enable verified pre-upgrade SQLite snapshots. The 3.4.0 release sources predate these changes.

OpsLink consolidates fleet SSH management, real-time server and container telemetry, SFTP file operations, Git/Compose deployments, multi-cloud management, GitHub API access, and AI agent tool execution into a **single hardened Rust binary** with an embedded React frontend.

Designed to run continuously on low-memory servers (`256 MiB` container memory cap, read-only root filesystem, non-root UID `65532`), OpsLink lets operators safely connect external AI clients (**Claude, Cursor, Codex, Gemini CLI, Antigravity, OpenAI GPT Actions**) to production infrastructure without ever exposing SSH private keys, cloud API secrets, or GitHub tokens to the model.

### Why OpsLink?

- **Pure Rust Backend, Zero Runtime Bloat**: Built on Tokio, Axum, and `russh` with embedded SQLite (WAL) or optional PostgreSQL 19 primary storage. No Python, Node.js runtime, or heavy external CLI dependencies on the server.
- **Zero-Exposure Credential Gateway**: Upstream SSH keys, cloud credentials, and GitHub tokens remain vault-encrypted at rest and never leave OpsLink. AI agents only invoke scoped, policy-enforced tools.
- **Unattended Background Execution**: Opt-in per-key `unattended` delegation allows authorized AI clients and automations to execute SSH/SFTP, multi-cloud, and GitHub API operations even after browser logout, vault lock, or container restart — without storing admin passwords.
- **Standard MCP + OAuth 2.1 Direct Login**: Exposes `/mcp` (Streamable HTTP) with RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata, RFC 7591 Dynamic Client Registration, CIMD, PKCE `S256`, and interactive browser consent (`/oauth/authorize`) so **ChatGPT Connectors, Antigravity, Claude, Cursor, and Codex** connect directly without copying static API keys — while remaining 100% compatible with existing `olk_` / `ows_` keys and `/api/v1/client/mcp`.
- **Panel-Wide Outbound Proxy**: Built-in HTTP/HTTPS/SOCKS5/SOCKS5h/Shadowsocks (`ss://`) outbound proxy (`Settings → Identity → Panel Proxy` or `opslink.toml [proxy]`) with `no_proxy` bypass, per-subsystem toggles (GitHub, Cloud, SSO, Alerts, AI fallback, external MCP), live hot-reload, and locked-vault persistence.
- **Single Authorization Plane**: One Access Center governs all OAuth AI clients and static keys (`olk_` & `ows_`), resource scopes, TOFU SSH fingerprint verification, security guardrails, real-time Effective Access previews, and Dry-Run simulations.

---

## Architecture

```mermaid
flowchart LR
    subgraph Clients["Operators & AI Clients"]
        Web["Web Console<br/>(Desktop & Mobile)"]
        MCP["MCP Clients<br/>(Claude / Cursor / Gemini CLI / Antigravity)"]
        API["REST / OpenAPI / OpenAI / Gemini<br/>Function Calling"]
    end

    subgraph ControlPlane["OpsLink Control Plane (Pure Rust · Single Binary)"]
        AC["Access Center & Policy Engine<br/>(Scopes · Guardrails · Dry-Run)"]
        Vault["AES-256-GCM Vault &<br/>HKDF/BLAKE3 Unattended Sealing"]
        Approval["Unified Approval Center<br/>(4-Source Review Queue)"]
        Copilot["Built-in AI Copilot &<br/>Telemetry Collector"]
    end

    subgraph Targets["Managed Infrastructure"]
        Hosts["SSH / SFTP / Docker / Compose Hosts"]
        Agents["Lightweight Linux Monitor Agents"]
        Clouds["Multi-Cloud APIs<br/>(Cloudflare · Aliyun · Tencent · Netcup)"]
        GitHub["GitHub REST API<br/>(PAT · OAuth · GitHub App)"]
    end

    Web --> ControlPlane
    MCP -->|JSON-RPC 2.0| AC
    API -->|Bearer olk_ / ows_| AC
    AC --> Vault
    AC --> Approval
    Vault --> Hosts
    Vault --> Clouds
    Vault --> GitHub
    Agents -->|Push Metrics| Copilot
    Copilot --> Hosts
```

---

## Core Capabilities

### 1. Unified Access Center & Policy Engine
- **Single Control Plane**: Manage all client access keys (`olk_`) and workspace service keys (`ows_`) in a responsive three-column workspace with live Effective Access previews.
- **Per-Key Run Modes**: Choose between **`unattended`** (independent background execution across vault locks and restarts) and **`manual`** (active only while an admin has unlocked the vault).
- **Atomic Grant Sealing**: Saving an `unattended` key atomically persists scope policies, batch-confirms TOFU SSH host fingerprints, and seals per-key SSH, Cloud, and GitHub credential delegations. Unchecking any resource immediately purges its delegation with zero zombie grants.
- **Built-in Dry-Run Simulator**: Test any tool + target host/cloud/GitHub account under simulated locked-vault conditions to see whether a call will be `allow`, `approval`, or `deny` (with exact missing scope or guardrail reason).

### 2. AI Client & Protocol Gateway (35 Scoped Tools)
OpsLink exposes a unified, dynamically filtered catalog of **35 tools** across five client protocols. Permission updates apply immediately without upgrading or reconnecting AI clients:

| Endpoint | Protocol | Supported Clients |
| --- | --- | --- |
| `POST /api/v1/client/mcp` | **MCP (JSON-RPC 2.0)** | Claude Desktop/Code, Cursor, Gemini CLI, Antigravity |
| `GET /api/v1/client/tools` & `POST /api/v1/client/tools/{name}` | **REST Tool API** | Custom agents, CI pipelines, curl/SDK automations |
| `GET /api/v1/client/openapi.json` | **OpenAPI 3.1** (Bearer-filtered) | OpenAI GPT Actions, API clients |
| `GET /api/v1/client/openai` & `POST /api/v1/client/openai/call` | **OpenAI Function Tools** | OpenAI Responses API & Chat Completions (`?format=chat`) |
| `GET /api/v1/client/gemini` & `POST /api/v1/client/gemini/call` | **Gemini Function Declarations** | Google Gemini API / SDKs |

| Tool Category | Scopes | Included Tools |
| --- | --- | --- |
| **Fleet & Monitoring** | `monitor`, `logs` | `hosts_list`, `fleet_status`, `host_metrics`, `metrics_history`, `incidents_list`, `containers_list`, `jobs_list`, `container_logs`, `service_logs`, `task_logs`, `job_logs` |
| **Diagnostics & Network** | `diagnose`, `network` | `server_diagnose`, `compose_list`, `network_probe` |
| **SSH, Files & Containers** | `shell`, `files`, `containers`, `compose`, `terminal`, `operate` | `server_exec`, `file_read`, `file_list`, `container_action`, `compose_action`, `terminal_list`, `terminal_tail`, `terminal_send` |
| **Projects & Databases** | `projects`, `deploy`, `database` | `projects_list`, `releases_list`, `service_preview`, `service_deploy`, `postgres_action` |
| **Multi-Cloud APIs** | `cloud.read`, `cloud.write` | `cloud_accounts_list`, `cloud_api_call` (Cloudflare, Alibaba Cloud, Tencent Cloud, Netcup) |
| **GitHub API (`3.3.0`)** | `github.read`, `github.write` | `github_accounts_list`, `github_repos_list`, `github_repo_get`, `github_api_call` |
| **Async Task Lifecycle** | *auto-enabled for queued writes* | `request_status`, `request_wait` |

### 3. GitHub API Gateway & Deployment Pipeline
- **Strict SSO vs. Repository Isolation**: GitHub SSO (`sso_links`) is exclusively for user sign-in identity—it never stores upstream tokens or grants repository access. Repository operations use vault-encrypted credentials (`project_keys`: fine-grained/classic PAT, OAuth, or GitHub App).
- **Private & Organization Repositories**: Real-time verification (`POST /api/v1/github/accounts/{id}/verify`) records authenticated login, OAuth/App scopes, private repo access, and accessible organizations.
- **Granular Controls**: Account-level `github.read` / `github.write` grants, optional `repo_allowlist` (`owner/repo` or `org/*`), high-risk `DELETE` protection, sensitive endpoint blocking (`/user/keys`, `/authorizations`, etc.), and one-click unattended grant re-sealing after PAT rotation.
- **Pinned Deployments**: Organize deployments by Project → Environment → Service with commit pinning, Compose stack updates, and managed PostgreSQL 19 services.

### 4. Fleet Telemetry, Terminal, SFTP & Multi-Cloud Workspaces
- **Real-Time & 30-Day Telemetry**: Fleet overview with CPU, RAM, disk, network, load, and per-container CPU/memory trends (15m to 30d). Collect metrics via SSH or deploy lightweight push-based Linux Docker Monitor Agents generated from the UI.
- **Interactive Workbench**: Multi-pane SSH terminal (with optional shared AI observation/control), responsive SFTP file browser, command snippets, and built-in AI Copilot (supporting OpenAI-compatible, Gemini, and Nexus AI providers).
- **Multi-Tenant Workspaces & Unified Approval Center**: Isolate team hosts, groups, and cloud accounts with RBAC and explicit cross-workspace sharing. Review and approve/reject all high-risk actions from a single Approval Center aggregating client API requests, workspace change plans, AI Copilot proposals, and unattended ops reviews.

---

## Security Model

| Layer | Implementation |
| --- | --- |
| **Vault Cryptography** | Argon2id key derivation (`19 MiB`, OWASP baseline) + AES-256-GCM authenticated encryption with per-record AAD and automatic memory zeroization (`zeroize`). |
| **Unattended Delegation** | Requires an operator-mounted 32-byte `0400`/`0600` key file outside `/data`. Grants use HKDF-SHA256 subkeys bound via BLAKE3 to exact key ID, host TOFU fingerprint, ciphertext digest, and GitHub App fingerprint. Credential rotation or key revocation triggers automatic SQLite invalidation. |
| **SSH Trust** | Strict TOFU host-key pinning (`known_hosts`). Host key mismatches block execution until explicitly verified by an administrator. |
| **Zero Secret Leakage** | Upstream tokens, private keys, and `Authorization` headers are never serialized into tool outputs, audit logs, or error payloads. Tool outputs are redacted and byte-bounded. |
| **Guardrails & Approvals** | Configurable per-key policies (`allow` / `approval` / `deny`) for destructive cloud deletes, force container removal/stops, dangerous shell commands, and high-risk GitHub `DELETE` calls. |
| **Authentication** | Password + TOTP 2FA, offline admin recovery codes, optional Google OIDC / GitHub SSO sign-in, Cloudflare Turnstile / Access integration, and session idle auto-lock. |
| **Container Hardening** | Non-root UID `65532`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 160`, `mem_limit: 256m`. |

---

## Quick Start

### 1. Prepare Configuration & Data Directory

```sh
mkdir -p opslink && cd opslink
curl -fsSLO https://raw.githubusercontent.com/utoptop/opslink/main/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/utoptop/opslink/main/opslink.toml.example -o opslink.toml

chmod 600 opslink.toml
sudo chown 65532:65532 opslink.toml
sudo install -d -m 0700 -o 65532 -g 65532 data
```

Edit `opslink.toml` (set `server.public_url` to your HTTPS origin and `auth.secure_cookie = true` behind a reverse proxy).

### 2. Optional: Enable Unattended Background Mode

Generate a dedicated 32-byte secret **outside** `./data` and mount it read-only:

```sh
sudo install -d -m 0700 -o 65532 -g 65532 secrets
head -c 32 /dev/urandom | sudo tee secrets/opslink-unattended >/dev/null
sudo chmod 0400 secrets/opslink-unattended
sudo chown 65532:65532 secrets/opslink-unattended
```

Enable `[unattended]` in `opslink.toml`:

```toml
[unattended]
enabled = true
key_file = "/run/secrets/opslink-unattended"
```

And mount `./secrets/opslink-unattended:/run/secrets/opslink-unattended:ro` in `docker-compose.yml`.

### 3. Validate Configuration & Launch

Compose pulls from GHCR by default. To pin the verified multi-platform digest from the [release workflow](https://github.com/utoptop/opslink/actions/workflows/docker-publish.yml), set `OPSLINK_IMAGE=ghcr.io/utoptop/opslink@sha256:<digest>` in your Compose `.env`. Stable releases update `ghcr.io/utoptop/opslink:latest` and `docker.io/utoptop/opslink:latest` after each registry verifies the signed multi-platform index. See [release and mirror recovery](docs/control-plane/release.md) for sync and retry instructions.

```sh
docker compose run --rm --no-deps aegis-ssh --config /etc/opslink/opslink.toml --check-config
docker compose up -d
```

Open `http://127.0.0.1:8080` (or your HTTPS reverse proxy) to complete initial admin enrollment and store your offline recovery code.

---

## Connecting an MCP Client

Create an Access Key in **Settings → Access Center**, grant the desired hosts, cloud accounts, or GitHub accounts, and add OpsLink to your MCP client configuration:

```json
{
  "mcpServers": {
    "opslink": {
      "url": "https://ops.example.org/api/v1/client/mcp",
      "headers": {
        "Authorization": "Bearer olk_YOUR_ACCESS_KEY"
      }
    }
  }
}
```

> **Tip**: All MCP responses strictly conform to JSON-RPC 2.0 and MCP `CallToolResult` schemas, with correlation IDs propagated in the `X-Request-Id` header and `error.data.request_id` / `structuredContent.error.request_id`.

---

## Configuration

OpsLink reads a single read-only TOML configuration file (`--config /etc/opslink/opslink.toml`). See [opslink.toml.example](opslink.toml.example) for all options.

| Section / Key | Default | Description |
| --- | --- | --- |
| `server.bind` | `0.0.0.0:8080` | HTTP/WebSocket listen address |
| `server.data_dir` | `/data` | SQLite database and runtime state directory |
| `server.public_url` | `""` | Browser-facing HTTPS origin (required for SSO, GitHub App callbacks & OpenAPI export) |
| `database.engine` | `sqlite` | Primary storage engine (`sqlite` or `postgres` for PostgreSQL 19) |
| `auth.vault_idle_secs` | `1800` | Automatic vault lock timeout after admin inactivity (seconds) |
| `auth.secure_cookie` | `false` | Enforce `Secure` session cookies (auto-enabled when `public_url` uses `https://`) |
| `auth.require_totp` | `false` | Require TOTP 2FA for all enrolled accounts |
| `monitor.background_secs` | `20` | Persistent background telemetry sampling interval (`15..300`s) |
| `monitor.retention_hours` | `24` | High-frequency sample retention (`1..720`h); 30-day archive is maintained separately |
| `unattended.enabled` | `false` | Enables per-key unattended SSH, Cloud, and GitHub execution while vault is locked |
| `github.client_id` / `client_secret` | `""` | GitHub OAuth App for **sign-in SSO only** (never grants repository access) |
| `github_app.*` | *(optional)* | Static GitHub App credentials alternative to the in-app manifest wizard |

---

## Building from Source & Testing

### Prerequisites
- Rust toolchain (Edition 2024)
- Node.js 20+ and npm (for building the embedded frontend)

### Local Build & Test Suite

```sh
# 1. Build embedded React frontend
(cd web && npm ci && npm run build)

# 2. Build Rust binary and run unit and integration tests
cargo build --locked
cargo test --locked

# 3. Run Playwright UI regression tests
(cd web && npx playwright test --workers=1)
```

### Multi-Arch Docker Image

```sh
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  --build-arg VERSION=3.9.0-dev \
  --build-arg VCS_REF="$(git rev-parse HEAD)" \
  -t opslink:dev \
  --output type=oci,dest=/tmp/opslink-dev.oci.tar .
```

---

## Documentation

[Control plane](docs/control-plane/architecture.md) · [Streamable HTTP](docs/control-plane/mcp.md) · [Client write controls](docs/control-plane/control.md) · [Screenshots](docs/control-plane/navigation.md) · [Validation and limits](docs/control-plane/results.md)

The local OCI build requires a multi-platform Buildx builder. Registry releases use the [tag-driven CI workflow](.github/workflows/docker-publish.yml). Use a new version matching both manifests and validate the immutable digest before deployment.

- **Releases & Upgrades**: [Changelog](CHANGELOG.md) · [Upgrade & Rollback Guide](docs/3.0.0/UPGRADE.md) · [Release Baseline](docs/3.0.1/RELEASE.md)
- **Architecture & Security**: [Architecture Overview](ARCHITECTURE.md) · [Authentication & SSO](docs/AUTHENTICATION.md) · [Unattended SSH Design](docs/2.9.0/UNATTENDED.md)
- **API & Integrations**: [AI Clients & Permissions](docs/CLIENTS.md) · [Client OpenAPI Spec](docs/3.0.2/openapi.json) · [Workspaces OpenAPI Spec](docs/3.0.2/workspaces.openapi.json)
- **Operations**: [Projects & GitHub App](docs/PROJECTS.md) · [Multi-Cloud & Approvals](docs/3.0.1/CLOUD.md) · [Monitor Agent Setup](docs/MONITOR_AGENT.md) · [PostgreSQL 19 Primary](docs/POSTGRES_PRIMARY.md)

---

## License & Acknowledgments

Released under the [MIT License](Cargo.toml).

Interface and operational concepts draw inspiration from [Termius](https://termius.com/), [Beszel](https://github.com/henrygd/beszel), and [Dokploy](https://github.com/dokploy/dokploy). GitHub integration uses the official [GitHub REST API](https://docs.github.com/en/rest).
