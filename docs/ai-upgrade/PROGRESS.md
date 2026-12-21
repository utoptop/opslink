# OpsLink AI Copilot 2.0 & Terminal AI — Upgrade Progress Tracker (`v2.9.0`)

## 2.9.0 · 2026-12-21 · 本地候选版，未部署

- P0 按用户、密钥、主机和操作权限复核，增加无人值守 SSH 委托、密钥轮换、排队和取消、重启恢复及远程结果校验。
- P1 修复 Darwin 命令兼容、虚拟挂载误告警、陈旧状态与 UTF-8 截断，验证断线恢复。
- P2 扩展到 25 个工具。补充网络检查、历史查询与统计、任务和授权 UI、v21 迁移、镜像来源和冷备演练。
- [源码审计](../2.9.0/AUDIT.md) · [验收和未验证项](../2.9.0/TESTS.md) · [升级与回退](../2.9.0/UPGRADE.md)

## 2.8.1 · 2026-12-20 已部署

- 「监控 → 多机总览」改为可搜索、按列排序的主机列表，CPU、内存和磁盘使用动态液位。移除多机合计，Docker 历史图仅请求所选主机。
- 「部署 Agent」支持单台和多台部署。SSH 指纹校验后通过标准输入投递安装包，首份有效采样与凭据切换同时提交。新增 v20 部署记录和过期清理。2.8.1 修复 systemd 私有运行目录问题，支持 SQLite 首次注册时明确指定单跳主机。
- 本机 Mac ARM64 与 utop AMD64 发布 `utoptop/opslink:2.8.1` 和 `latest`。r 冷备后完成升级，保留 SQLite。ALi、dm、r 均已部署独立 Agent，不依赖管理员解锁采集。再次重启 OpsLink 后 71 秒内，新增登录会话 0，每台新增 4 条样本。46 个运行容器均有内存读数。
- Rust 103 项和 Chrome 13 项通过。锁库、退出登录、重启及单机吊销在隔离环境验证。长时间中断不补录离线读数。[部署说明](../MONITOR_AGENT.md) · [实测记录](../../TEST_REPORT.md)

## 2.7.0 · 2026-12-20 已部署

- 「监控」增加可筛选的 Docker 内存和 CPU 堆叠图。底部只保留时间刻度。读数浮层支持多列、固定和键盘操作，验证 53 个容器及 KiB 级读数。
- 多机总览、单机详情和 AI 主机历史查询支持最长 30 天。高频记录按原配置保留，独立的半小时归档按需回填。图表注明实际可用时段与采样峰值。
- 103 项 Rust 测试及 12 项 Chrome 回归通过。SQLite 与 PostgreSQL 19 通过迁移、过期清理及重启验收。
- Mac ARM64 和 utop AMD64 已推送 `utoptop/opslink:2.7.0` 与 `latest`。r 冷备后完成升级，3 台主机回填 147 条归档。SSH 采集恢复需要管理员首次解锁。[验收记录](../../TEST_REPORT.md)

## 2.6.0 · 2026-12-20 已部署

- 新登录默认进入「监控 → 多机总览」。先显示历史数据再增量同步，采集失败保留旧读数并标明状态。主机库按需加载，主入口 gzip 从 118.50 kB 降至 114.82 kB。
- 「账号与安全 → API 与客户端」提供 8 种配置模板、同源连接测试、按密钥筛选的调用记录、审批状态更新与结果查看。新增 `fleet_status` 和 `request_wait`，共 24 项工具。
- Turbo 需管理员重新验证，按密钥临时启用 5、15 或 30 分钟。到期、锁库、重启或主动关闭后恢复审批。旧申请不自动批准。终端重新授权后旧输入请求失效。
- Mac ARM64 与 utop AMD64 已发布，`utoptop/opslink:2.6.0` 和 `latest` 均为 `sha256:bf21c03390972ac881d408477a1615dedab606152fd420f2cb4659ca684fe216`。
- r 保留 SQLite，v17 升级到 v18。冷备 `/A/service-run/opslink/backups/pre-2.6.0-20261220T085033Z`，回退镜像 `utoptop/opslink:rollback-20261220T085033Z`。配置不变，升级后健康检查和完整性校验通过。
- Rust 100 项和 Chrome 10 项回归通过。Codex 与 Gemini CLI 经实际配置各完成 11 次工具调用，使用本机模拟模型和临时 SSH。Antigravity CLI 通过配置导入。见[验收记录](../../TEST_REPORT.md)。

## 2.5.0 · 2026-12-20 已部署

- Mac 和 utop 双架构发布完成，`utoptop/opslink:2.5.0` 与 `latest` 均为 `sha256:3d7111897002d4a8d60085cc3818b224b5db229aa08866948aa9a03da5216b62`。r 冷备 `/A/service-run/opslink/backups/pre-2.5.0-20261220T052935Z`，回退镜像 `utoptop/opslink:rollback-20261220T052935Z`。
- r 保留 SQLite，升级到 v17。健康、配置、原数据及公网接口检查通过，未签发外部密钥。100 项 Rust 测试、10 项浏览器测试通过。详见[验收记录](../../TEST_REPORT.md)。
- Google OIDC 和 GitHub 可在登录后解锁管理员凭据库。已启用 TOTP 时仅追加动态码。旧绑定需本人用本地密码登录一次，之后可直接使用单点登录。用户改名时自动重新封装。
- 新增 API 与客户端。支持 22 项工具、GPT Actions、OpenAI 与 Gemini 函数事件及 MCP。按主机和权限授予，默认审批，可对指定密钥开启直控。变更具有去重标识和审计。旧版升级不自动签发密钥。
- 合并主机库重复入口。侧栏只显示已连接的终端，命令片段按需读取，Compose 高风险操作从常用操作区分组移出。主入口 gzip 从 137.45 kB 降至 118.50 kB。

## 2.4.0 · 2026-12-20 已发布

- 双架构镜像发布完成。r 通过 SQLite 升级、备份、登录请求、健康和公网检查。86 项 Rust 测试、9 项浏览器测试通过，详见[验收记录](../../TEST_REPORT.md)。

- 身份登录与项目 GitHub App 使用不同的应用、授权状态及回调。未绑定身份可重新选账号。仓库和分支支持分页选择、筛选、重试与固定提交预览。
- 项目工作区按项目、环境、服务组织，密钥、来源和历史独立。服务使用独立 Compose 项目名并核对版本，保护已引用记录和运行中的发布。
- 增加 PostgreSQL 19 项目服务和可选单写主存储。旧 SQLite 默认原地升级到 v16。
- 减少会话活跃时间写入、隐藏页面轮询和重复列表刷新，限制容器分配器内存保留并增加任务与发布索引。

## 2.3.0 · 2026-12-19

- Copilot 首屏与消息区重新排版。输入栏自动增长，附件、图片和工具保留，GitHub 从输入区迁入项目页。终端新建标签先选服务器，工作区支持浏览器全屏。
- 本地登录改为密码通过后按需验证动态码。项目管理员可授权 GitHub 并从列表选择仓库与默认分支。
- 配置改用 `opslink.toml`。已双架构发布并冷备升级 r。详见 [验收与截图](../../TEST_REPORT.md)、[认证](../AUTHENTICATION.md)、[GitHub 项目](../PROJECTS.md) 和 [升级说明](../../UPGRADE.md)。

## 2.2.0 · 2026-12-19

- 登录方式独立管理，支持可解绑的 TOTP、Google OIDC、GitHub SSO 和短时登录。后台采样不延长登录。
- 登录、主机、导航、账号、监控和移动界面完成改版。监控串联主机异常、容器趋势、告警和 AI 诊断。
- 密钥库接入项目发布。GitHub 项目可从主机和 Compose 发起，按提交预览、确认、执行和核实结果。
- 双架构版本发布并完成 r 冷备升级。详见 [开发进度](../../DEVELOPMENT_PROGRESS.md) 和 [验收与截图](../../TEST_REPORT.md)。

## 2.1.0 · 2026-12-18

- 对话内显式生图与后台任务、计费、会话恢复打通。独立绘图页已移除。
- 终端助手默认使用用户预览的片段。代码仅填入命令栏。实时共享和接管需要独立授权。
- 告警触发的只读维护增加持续时间、冷却、日限额、事件去重和恢复记录。默认关闭。
- 详见 [验收记录](../../TEST_REPORT.md) 和 [升级与回退](../../UPGRADE.md)。

## v2.0.0 历史记录

| Stage | Scope | Status | Verification |
|---|---|---|---|
| **Phase 0** | Full codebase audit, budget error root cause, architecture & migration plan, `docs/ai-upgrade/*` baseline | **DONE** | 47/47 baseline tests green |
| **Upgrade 1** | Docked resizable right-side Terminal AI Drawer + live redacted screen tail + 1-click Insert/Run + opt-in **AI 接管终端** (`terminal_send_input`) + instant revoke on toggle-off/Vault lock | **DONE** | `phase5::t1` PASS + frontend build green |
| **Phase 1** | Unified AI Gateway (`src/ai/gateway/*`), DB `v13.sql` non-destructive migration (widened `ai_providers` + 13 tables), `ModelRegistry`, 24-capability `CapabilityRegistry` | **DONE** | `copilot_recovery` v8→v13 PASS + `phase5` PASS |
| **Phase 2** | Native Multi-Provider Adapters: OpenAI, Gemini, Anthropic Claude SSE, DeepSeek `reasoning_content`, Ollama native NDJSON + SSRF/LAN Allowlist, OpenAI-Compatible, Nexus | **DONE** | `phase3` + `phase5::t2` PASS |
| **Phase 3** | Unified 9-Tab **AI 管理中心** (`AiAdminCenter.tsx`) & 21-preset `AiSettingsModal.tsx` | **DONE** | `npm run typecheck && npm run build` PASS |
| **Phase 4** | Vault-encrypted `<data_dir>/assets/<uuid>.enc` storage, magic-byte check, owner isolation, async **AI 绘图工作台** (`ImageStudio.tsx`), in-chat `generate_image` tool | **DONE** | `phase5::t3` PASS |
| **Phase 5** | Unified Tool Registry & Remote HTTP/SSE MCP Server Governance (`stdio` blocked, SSRF enforced, namespaced `require_approval`) | **DONE** | `phase5::t4` PASS |
| **Phase 6** | Atomic Multi-Scope Budget System (`ai_budget_reservations`, 10 structured `GatewayErrorCode`s fixing `预算耗尽`), Smart Model Router (11 scenarios × 9 strategies + cross-provider delegation), Versioned Prompts, Secret-Scrubbed Memory, Session Compaction & Branching, `ai_request_logs` | **DONE** | `phase5::t3,t4` PASS |
| **Phase 7** | Copilot 2.0 Chat UI (`AiWorkspace.tsx`, `ModelSwitcher.tsx`, `RichMessage.tsx`, `Sidebar.tsx`, `App.tsx`) | **DONE** | `npm run typecheck && npm run build` PASS |
| **Phase 8** | 21-Vendor Catalog (14 Extended Presets: Qwen, GLM, Kimi, Doubao, xAI, Mistral, OpenRouter, Azure, Bedrock, LM Studio, vLLM, SiliconFlow, New API, One API) | **DONE** | `phase5::t2` catalog check PASS (Mock/Preset; clearly marked not live-verified) |
| **Phase 9** | Full 52/52 Automated Verification, Clippy Clean, 9 Refreshed Docs, `v2.0.0` Multi-Arch Release & Production Upgrade on `r.aosn.de` | **DONE** | 52/52 tests PASS; `utoptop/opslink:2.0.0` + `latest` pushed; `r.aosn.de` live healthy (`21.66 MiB / 256 MiB`, v13 migrated, cold backup verified) |
