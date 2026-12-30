# 变更记录

## 3.9.1 · 终端会话恢复

- 终端隐藏时保持原尺寸，切回时重绘。服务器每 20 秒发送 WebSocket 心跳，浏览器返回前台后立即检查连接。
- 意外断线后，原登录会话可在 30 分钟内接回同一 SSH 终端。每个终端最多在内存保留 256 KiB 输出，按字节补发并提示溢出。断线期间禁止输入，不自动重发命令或另开 Shell。
- 恢复仅限原主机、同一登录会话和同一次保险库解锁。断线撤销终端共享与 AI 控制。关闭终端、锁库、注销、授权到期或服务重启均会结束会话。保活不延长安全超时。

## 3.9.0 · GitHub 多应用与安装隔离

- 在「集成 → GitHub → 连接账号」选择、创建或导入多个 GitHub App。默认私有，跨账号安装需要在创建时明确选择公开。旧配置不会自动公开。
- 每次授权绑定应用、会话、PKCE 和凭据版本。安装按 GitHub 数字身份校验。REST、MCP、项目部署按账户对应的 App 和安装实例选择凭据，原有 OAuth 和 PAT 仍可独立使用。
- 新增应用级签名 Webhook、重复投递检查、权限检测、应用密钥轮换及安装卸载。授权范围变化撤销受影响的客户端委托。项目目录也检查 GitHub 连接所有权。
- 数据库 v33 保留旧密文和引用。参阅[多应用接入与限制](docs/control-plane/github.md)及[升级回滚](docs/control-plane/upgrade.md)。本次未使用两套真实 GitHub App 和两个账号做跨账号验收。

## 3.8.0 · 组织、团队与授权边界

- 账户与安全新增组织、成员、团队、自定义角色、权限来源、审批、审计和设备会话。工作空间使用稳定组织 ID、已有成员和集成引用。旧版同名组织保持隔离，旧空间需所有者主动接管。
- 受管空间的直接角色和团队授权受组织上限、显式拒绝、资源组、期限及暂停策略约束。成员旧接口和组织接口共用审批事务，支持一次性邀请、所有权转移、撤销其他会话和权限变更时取消未执行的任务。
- MCP、REST 和兼容客户端执行前复核密钥发行者、授权范围和工具清单。OAuth 同意与保存范围不一致时拒绝签发。敏感配置变更使旧同意失效，密钥轮换区分新旧发行者。
- 新 GitHub 和个人云凭据记录所有者。工作空间引用按资源组授权，共享不会自动继承无人值守委托。旧团队的 GitHub 工具需由管理员补充显式绑定。来源无法确认的服务密钥在组织接管后需要轮换。
- 数据库迁移至 v32。升级前阅读[接口、权限规则和限制](docs/control-plane/iam.md)，备份数据卷、配置、密钥和旧镜像，按[恢复步骤](docs/control-plane/upgrade.md)在隔离环境演练。

## 3.7.0 · GitHub 多账户、变更审批及部署保护

- 在「集成 → GitHub」管理 PAT、独立资源 OAuth、GitHub App 安装、仓库、代码、Issue、PR、Actions、Release、Packages 和安全告警。移除项目中的重复账号配置，保留已有凭据引用。新 OAuth 使用独立客户端、一次性授权和 PKCE，校验实际返回权限。
- MCP 和兼容客户端通过 github_capabilities 与 github_operation 发现和调用操作。账号按本地 ID 选择，凭据轮换核验 GitHub 身份。修复旧通用接口绕过仓库范围的问题。
- 新写入需加密预览和批准，校验凭据、权限、分支与提交。支持同一工作分支的多文件提交。中断结果标记为未知。兼容旧版纯文本 Issue 创建，其他旧写入按已注册操作审批或拒绝。
- 增加可选的仓库同步及签名事件收件箱。事件只关联本地服务。Compose 会阻止缺少 CI、安全检查或固定镜像摘要的部署，符合条件时尝试恢复旧配置。
- 数据库迁移至 v31。升级前备份数据卷、密钥与旧镜像，查看[协议与边界](docs/control-plane/github.md)及[恢复步骤](docs/control-plane/upgrade.md)。

## 3.6.0 · 授权中心与控制台界面

- 统一深浅主题、侧栏、顶栏、搜索和表单样式，合并同类重复通知。授权中心按客户端授权、OAuth 应用、审批队列和调用审计分区，支持键盘导航及移动端列表。
- 选择一条授权后分项编辑。资源可搜索并只显示已选项。批量角色修改仅作用于筛选结果中已勾选的主机。更换工作空间会清空草稿中的资源和主机标签。
- 新建客户端密钥默认仅在管理员解锁保险库时运行，新增资源默认只读。已有密钥保留原运行模式。预览区分已保存的授权与草稿，保存和模拟均保留已有工具操作限制。
- 分开显示 OAuth 客户端身份、回调地址、请求范围和资源选择。签发成功后如果刷新失败，重试只读取授权列表。本次没有数据库迁移或 API 变更。

## 3.5.3 · 签名工具兼容性

- 3.5.2 两种架构均通过镜像扫描和启动检查。安装器不支持 Cosign 3 的签名包格式，未发布正式镜像。
- 两个发布任务升级到固定提交的 cosign-installer v4.1.4，保留 Cosign v3.1.7 和发布前验签。Compose 默认从 GHCR 获取镜像，可通过 `OPSLINK_IMAGE` 固定摘要或指定镜像仓库。数据库版本仍为 v30。

## 3.5.2 · 分架构镜像扫描

- 3.5.1 的 ARM64 扫描未生成报告，未发布正式镜像。保留原 Git 标签。
- 按构建目标指定 Trivy 远程镜像平台。发布前校验扫描报告的操作系统、架构与漏洞结果。数据库版本仍为 v30。

## 3.5.1 · 镜像运行时与发布检查

- 3.5.0 的镜像扫描未通过，未发布正式镜像。保留原 Git 标签。
- 改用原生 musl 静态链接与固定摘要的非 root 运行时。移除对旧运行时 glibc 和 libssl 的依赖。两个架构分别验证 ELF、镜像漏洞、启动、就绪、版本与源码 SHA。
- 数据库仍为 v30。从 3.4.0 升级前请先阅读下方授权变化与[回滚说明](docs/control-plane/upgrade.md)。

## 3.5.0 · 控制平面与授权边界（数据库 v30）

- OAuth 授权收紧至所选范围、资源与当前策略版本。签发新密钥时在同一事务内创建授权码。刷新、撤销、修改授权和密钥轮换后重新检查。**升级后旧 OAuth 会话需要重新授权**。原 API Key 和客户端注册保留。
- MCP 按权限筛选和分页发现，增加工具 Schema 资源、只作审查的提示模板、请求进度和限定会话的只读取消。未授权目标统一拒绝。外部目录探测加入协商、分页和冲突处理。[协议说明](docs/control-plane/mcp.md)
- 个人密钥写入可暂停。已排队和待审批的个人写入取消，恢复要求重新验证身份且不重放任务。工作空间服务密钥、其他执行入口与已发出的命令不受此开关控制。[控制接口](docs/control-plane/control.md)
- 云账户连接模式、采集能力、到期规则和工作空间变更类型统一从 Rust 注册表读取。补全云账户测试、迁移与共享相关的 [OpenAPI 契约](docs/3.0.2/workspaces.openapi.json)。四家云只测本地夹具。
- 新建个人密钥的主机预设改为只读，写入默认使用面板审批。支持同源连接测试，切换其他密钥时清除新签发的令牌展示。界面在撤销后才提供删除按钮。
- 新增七组导航、命令面板收藏与历史、个人调用路径和按游标重连的状态流。Docker 套接字采集改为显式选择。[界面说明](docs/control-plane/navigation.md)
- 新增就绪探测和追踪标识。配置备份密钥后，升级旧 SQLite 库前生成加密快照并解密校验。[升级与回滚](docs/control-plane/upgrade.md)
- 调整镜像发布流程。正式发布要求匹配代码版本的新标签，通过 CI、架构扫描、SBOM、来源和签名检查。先发布 GHCR，再按相同摘要同步 Docker Hub，支持单独重试同步。详见[发布手册](docs/control-plane/release.md)。

## 3.4.0

- **标准 MCP Streamable HTTP + OAuth 2.1 直接登录授权（schema v29）**：新增标准根路径 `/mcp`（与既有 `/api/v1/client/mcp` 100% 互通并完全兼容既有 `olk_`/`ows_` 密钥），完整实现 RFC 9728（Protected Resource Metadata + 401 `WWW-Authenticate`）、RFC 8414（Authorization Server Metadata + OpenID Discovery 别名）、RFC 7591 动态客户端注册（`/oauth/register`）、MCP Client ID Metadata Documents（CIMD）、PKCE S256、RFC 8707 Resource Indicators、令牌轮换刷新（`/oauth/token`，锁库后仍可自动刷新）及 RFC 7009 吊销（`/oauth/revoke`）。ChatGPT Connectors / Apps、Antigravity、Claude、Cursor、Codex 等 AI 客户端只需粘贴 `/mcp` 地址即可自动唤起 OpsLink 浏览器登录与细粒度权限确认页（`/oauth/authorize`）。
- **授权管理页面优化**：授权中心顶部新增标准 MCP 快速接入条与多客户端直连指南弹窗；新增「OAuth 应用」管理视图（一键复制全部 OAuth 2.1 发现端点、查看活跃会话、吊销/删除客户端及手动注册静态 OAuth 客户端）；列表新增认证方式筛选（OAuth 直连 / 静态 API Key）与 OAuth 来源徽标；密钥详情页支持查看关联 OAuth 会话与一键吊销，权限改动对已连 OAuth 客户端实时生效。
- **全站面板出站代理（Panel Outbound Proxy）**：新增 `src/security/proxy.rs` 与 `GET/PUT /api/v1/settings/proxy`、`POST /api/v1/settings/proxy/test`，支持 `direct` / `custom` / `env`（`opslink.toml [proxy]` 与环境变量），支持 `http://`、`https://`、`socks5://`、`socks5h://` 及 Shadowsocks `ss://`（含订阅导入）、`no_proxy` 绕过列表与按模块开关（GitHub API/仓库、云账户 API、SSO 登录/Turnstile/CF Access、告警 Webhook、AI 全局默认回退、外部 MCP 服务）；本地独立加密持久化，锁库、登录前及重启后自动生效且保存即热更新；在「设置 → 账号与安全 → 网络代理」提供完整配置与多目标实时测速 UI。
- **自动化 GitHub Actions 构建发布**：新增 `.github/workflows/ci.yml`（前后端 CI 检查与单测）与 `.github/workflows/docker-publish.yml`（原生 `linux/amd64` + `linux/arm64` 并行构建、GHA 缓存、OCI 多架构清单合并，自动发布至 GHCR 并按配置自动双推 Docker Hub）。

## 3.3.1

- 修复授权中心为已有 API Key 保存 GitHub App（`app-*`）后台独立授权时触发的 HTTP 500（`no such table: app_settings`）：`github_app_fingerprint()` 改为读取真实存在的 `github_registration` 表（`SELECT secret FROM github_registration WHERE id=1`），与 `catalog::github_settings()` 保持一致。
- 新增非破坏性自动数据库迁移 **schema v28**（[v28.sql](src/db/v28.sql)）：幂等确保 `settings`、`ai_settings`、`github_registration`、`github_account_meta`、`access_key_github_grants` 完整存在，无损回填升级前已绑定的 GitHub 账户元数据（不重置或改动已有数据），并新增 `github_registration` 变更/删除自动失效触发器防止旧 App 独立托付残留。
- 完善 GitHub App 绑定与查询细节：绑定 GitHub App 安装时同步写入 `github_account_meta`；`verify` 扫描范围扩大至 30 仓库；`github_repos_list` 增加 `github_login/query` 直查回退；修复授权中心前端脏状态对比对 `unattended_ready` 临时字段的误判。
- 补齐旧库（v26 → v28）与新库全链路回归测试，覆盖已有 API Key 授权编辑/撤销、GitHub App 锁库后 RS256 JWT 后台独立运行、私有库查询、读写隔离及原有 SSH / 云 API 隔离不受影响。

## 3.3.0

- 统一 GitHub 账户管理（schema v27：`github_account_meta` + `access_key_github_grants` + 自动失效触发器）：复用已绑定 `project_keys (kind='github')`（PAT / OAuth / GitHub App）与凭据库静态加密；显式区分 GitHub SSO 登录身份（`sso_links`，不保存上游 Token、不授予仓库权限）与仓库访问凭据，支持私有仓库、组织仓库及真实 GitHub API 权限验证（`GET/POST /api/v1/github/accounts`、`POST /api/v1/github/accounts/{id}/verify`、`DELETE /api/v1/github/accounts/{id}`、`POST /api/v1/access-center/github-reseal`）。
- 新增 4 个跨客户端 GitHub 工具并统一注册到 MCP / REST / OpenAPI / OpenAI / Gemini 发现接口（权限调整即时生效，无需升级客户端）：`github_accounts_list`、`github_repos_list`、`github_repo_get`、`github_api_call`，覆盖仓库搜索、分支、提交、文件/目录读取与授权范围内 REST 写入。
- 新增 `github.read` / `github.write` 权限与账户级授权（含可选 `repo_allowlist` 与 DELETE 护栏）；支持 `unattended` 后台独立运行（基于 `OPSLINK_UNATTENDED_KEY_FILE` 独立封存 PAT / GitHub App 私钥，退出网页、凭据库锁定与重启后仍独立运行），全链路禁止向上游或 AI 暴露凭据。

## 3.2.0

- 前端信息架构与主导航全面重构：侧栏收口为「工作台 / 部署 / 工作空间 / 自动化 / 设置」五组；「Compose」合并为「项目与部署」子标签（`项目 | Compose | Git 来源 | 发布历史 | 部署凭据`，保留旧路径自动重定向）；「工作空间」取消独立全屏外壳，改为共用主侧栏与顶栏并内置顶部空间切换器（切换空间不中断活动终端会话）；彻底移除「账号与安全」中重复的授权中心标签与快速切换残留 `clients` 入口；「工作空间 → 服务与密钥」更名为「客户端密钥」。
- 核心业务闭环升级：新增统一「审批中心」聚合全站 4 类审批源（客户端操作、工作空间变更计划、AI Copilot 变更提案、运维独立审批）并支持侧栏待审批角标；云凭据轮换新增后端原子重签接口 `POST /api/v1/access-center/cloud-reseal`，轮换后支持「一键重新签发后台托付」或直达授权中心复核；抹平授权中心 `olk_`/`ows_` 心智割裂。
- 样式冲突修复与组件统一：AI 管理中心全部 CSS 前缀由 `ac-*` 重命名为 `aia-*`，彻底根治与授权中心 `.ac-grid`/`.ac-title` 懒加载互相污染；授权中心审批与调用日志 10 个无样式 `ca-*` 类全面替换为统一 `ui-*` 组件；消除授权中心与工作空间重复 H1；全站 27 处原生 `confirm()`/`prompt()` 全部替换为统一 `ui-modal`/`ConfirmModal` 并收口 4 套弹窗实现；监控、AI Copilot、AI 管理中心、Agent 部署、终端与命令片段全面接入 `ui-*`。
- 响应式、主题与术语清理：全站 16 种 `@media` 像素断点收敛为 3 档标准断点（`<640px` / `<900px` / `>=1280px`）；SFTP `<900px`（含 375px）自动切换为单窗格 + 顶部窗格切换 Tab；补全 `daylight` 等 5 主题完整语义色 CSS 变量并迁移 250+ 处硬编码色板；全站术语统一（凭据库 / 账号 / 云账户 / 凭据 / 部署密钥库 / 后台独立运行 / 主机），清理 121 个废弃 i18n key 及 `model-hub`（`AiSettingsModal`）与 5 个历史死组件文件。

## 3.1.0

- 授权与访问体系重构升级（schema v26：`access_key_profiles` + `access_key_cloud_grants` + 自动失效触发器），100% 向后兼容既有 `olk_` / `ows_` 密钥、MCP 与 REST 协议。
- 唯一授权入口「授权中心 / Access Center」：合并原「设置 → API 与客户端」与「工作空间 → 服务与密钥」；工作空间「服务与密钥」改为快捷引导卡片跳转至授权中心（自动按该空间筛选）；「工作空间 → 云账户」移除散落的独立调用开关，回归纯云凭据管理。
- Key 级运行模式（`unattended` 后台独立运行 vs `manual` 仅手动解锁）与原子化保存托付：在单事务内同时完成权限/资源矩阵保存、已勾选主机批量 TOFU 指纹确认及 SSH 独立托付、已勾选云账户按 Key 隔离的后台独立解密副本签发，取消勾选自动回收无僵尸授权。
- 三栏响应式「授权中心」前端（1280px+ 三栏 / 375px 移动端列表与详情抽屉、深浅主题适配）：左栏统一密钥列表与筛选、中栏 4 块顺序卡片（身份与作用域 / 运行模式与 `key_file` 就绪检测 / 主机+云账户资源授权矩阵 / 安全护栏与审批策略）、右栏实时生效预览 + 配置复制 + 权限模拟测试（Dry-Run）。
- 接口细节补齐：所有 REST 与 MCP 错误 JSON 响应体统一补齐与 `X-Request-Id` 响应头一致的 `request_id` 字段；Workspaces OpenAPI 规范版本号与主服务同步至 `3.1.0`。

## 3.0.7

- 纯前端 UI 与交互规范统一升级（零后端业务逻辑、API 契约、权限模型及监控采集变动）。
- 统一设计系统（`web/src/ui/tokens.css` 与 `web/src/ui/index.tsx`）：沉淀全局布局、字号层级、间距、语义色（primary / success / warning / danger / info / neutral）、深浅 5 主题 WCAG AA 对比度修正（`sunset` / `daylight` 次级文本提升至 >= 4.5:1）与 375px 移动端响应式规范；抽离并全站复用 `Button`、`Input`、`Select`、`FormField`、`Table`、`Modal`、`ConfirmModal`（含影响范围清单）、`Drawer`、`StatusBadge`、`EmptyState`、`ErrorBanner`、`PermissionBanner`、`Skeleton`、`TaskProgress`、`Toast`、`useDirtyGuard` / `DirtyBadge`、`SearchInput`、`Pagination`、`PageHeader`。
- 统一全站 8 大核心页面（主机库、云服务中心、项目与部署、Compose、工作空间、API 与客户端、运维中心、终端 / SFTP）交互规范：列表补齐搜索 / 筛选 / 排序 / 分页 / 批量操作 / 骨架屏 / 空状态 / 错误重试；表单统一前端校验、未保存离开提醒（dirty guard）与防重复提交；全面替换残留原生 `window.confirm` 为带影响范围说明的 `ConfirmModal`；补齐 Tab 焦点环、Esc 关闭弹窗 / 抽屉、Enter 提交及关键控件 `aria-*` 属性。

## 3.0.6

- 导航与云凭据彻底收口：左侧导航与页面标题将「项目与密钥 / Projects & secrets」更名为「项目与部署 / Projects」；新增 schema v25（`ws_cloud_shares` 跨工作空间引用共享表 + `cloud_key_migrations` 可回滚迁移账本），支持经明确授权的跨空间引用共享（不重复存储密钥、严控 workspace 隔离）及旧版 Cloudflare 凭据的幂等/可重复/可回滚迁移（不合并不同 Token）。
- Cloudflare 凭据与两段式校验精细化：严格区分 OpsLink 内部账户 UUID、Cloudflare 32 位 hex Account ID 与校验返回的 Token ID（拒绝将 Token ID 当作 Account ID 保存）；表单按用户级 / 账户级（`cfat_`）动态切换必填项与校验端点；校验结果拆分展示 ① Token 有效性 与 ② Zones / DNS / R2 实际资源访问权限。
- API 授权与独立调用（脱锁运行）：Key 权限变更自动同步工具白名单并即时刷新 `/openapi.json` 与 MCP `tools/list`，Key 卡片展示实际生效工具清单与关联云账户，工作空间服务账户支持原地编辑；打通已授权云账户（含写操作）的无网页会话/锁库/重启后独立解密执行（`unattended::cloud_scope`），不降低静态加密强度与授权隔离。
- 错误处理与协议兼容：上游 403/4xx/5xx 透传或映射真实 HTTP 状态码，统一返回 `http_status` / `error_code` / `execution_status` / `upstream_status` / `upstream_error` / `request_id`；MCP 端点保持 JSON-RPC 2.0 兼容并明确返回 `isError: true` + 同款结构化错误体。
- 结构化接口增强：`compose_list` 返回结构化 `projects`（名称/状态/配置文件/服务数）；`container_logs` / `service_logs` / `job_logs` 支持 `offset` / `limit` / `filter` / `since` 分页过滤，且 `job_logs` 支持 1–10 条有界批量查询（`job_ids`，总输出 ≤ 32 KiB）并修复 `file_read` / `file_list` 任务日志为空的问题。

## 3.0.5

- 统一上游云服务商配置入口：彻底移除「项目与密钥 → 密钥库」中的 Cloudflare 入口，内置一次性迁移逻辑在凭据库解锁后将存量 `project_keys` 中的 Cloudflare 令牌平滑迁移至 `personal` 工作空间 `ws_cloud_accounts`。
- 新增数据库迁移 v24，为 Cloudflare 独立规范的 `account_id` 字段（不再借用 `region`，同时保持历史密文 AAD 兼容）；Cloudflare Token 测试/校验自动兼容用户级（`/user/tokens/verify`）与账户级（`/accounts/{account_id}/tokens/verify`）；同步失败持久化并在云账户页直接展示具体错误摘要（如缺少 `Zone:DNS:Read`）。
- 在全局「API 与客户端」Key 编辑与列表页可视化展示关联工作空间（默认 `personal`）及可访问的云账户列表。
- `GET /api/v1/client/openapi.json` 支持携带 `Authorization: Bearer <key>` 按实际权限动态过滤仅返回已授权工具，无鉴权访问时在操作 `description` 中明确标注所需 scope；全面修正全部 31 个工具的 `readOnlyHint` / `destructiveHint`（修复 `file_read`、`file_list`、`service_preview` 被误标为写/破坏性操作的问题）。
- 修复 Rust Agent 与后端的 Docker Socket 状态探测，直接探测 `/var/run/docker.sock` 并准确区分 `connected` / `socket_missing` / `permission_denied` / `daemon_unreachable`，杜绝把 socket 权限不足误报成 `not_installed`。
- 修复 `job_logs`（解密并脱敏返回真实 `stdout`/`stderr`，不再只返回 `API · <id>` 占位符，上限 32 KiB）与 `service_logs`（systemd unit 不存在时明确返回 `404 NOT_FOUND`）。

## 3.0.4

- 修复现有个人 Key 与工作空间 Service Account（含静态主机绑定及旧工具白名单）编辑 `cloud.read` / `cloud.write` 后仍 403 或看不到云工具的问题，修改后服务端即时生效，MCP `tools/list` 与 `/client/tools` 动态暴露 `cloud_accounts_list` 与 `cloud_api_call`。
- Rust Agent 升级为原生 HTTP over Unix Socket 直连 `/var/run/docker.sock`（支持 `DOCKER_HOST`），面板生成的 Docker/Compose 模板默认挂载该 socket，并准确区分 `socket_missing` / `permission_denied` / `daemon_unreachable`。
- 升级 `container_logs`（支持 `tail` 默认 100/最大 500、`since`、关键字过滤，上限 32 KiB），新增只读脱敏 `job_logs`（上限 32 KiB）。
- 严格区分 `404 NOT_FOUND`（未知 host_id/工具/云账号/job_id）与 `403 CLIENT_SCOPE`；网络探针缺宿主机命令时明确返回 `dependency_missing`；优化 macOS 采集耗时至 < 1s（实测 ~95ms）。

## 3.0.3

- 客户端 MCP 与 REST 接口升级为低 Token 统一云厂商 API 网关，收敛暴露 `cloud_accounts_list` 与 `cloud_api_call` 两个通用工具，自动完成 Cloudflare（Bearer）、阿里云（ACS3-HMAC-SHA256）、腾讯云（TC3-HMAC-SHA256）及 netcup（CCP 自动登录登出 / SCP Bearer）认证与签名。
- 新增客户端 API Key 独立的 `cloud.read` / `cloud.write` 权限开关（兼容静态与动态 scope，纯云密钥免选主机）；无 `cloud.write` 权限发起写操作明确返回 `403` 与缺失权限说明。
- 实施严格官方域名白名单防 SSRF、写操作脱敏审计日志、高危删除类操作（`DELETE`、`Delete*`、`Terminate*`、`Release*`）默认走 OpsLink 面板审批流程并复用 `request_status`/`request_wait`，以及超过 32 KiB 响应体自动截断与原字节数提示。

## 3.0.2

- 为个人和工作空间密钥提供三项缓存云资源查询，需显式授予 cloud.read。MCP 提供脱敏后的错误状态与详情。REST 区分参数、权限和工具不存在。
- 修复非登录 SSH 环境的网络诊断运行时识别和超时处理。优化 macOS 首采网络速率，区分 Docker 连接失败原因。
- 新 Agent 仅接受[管理员面板签发的容器部署配置](docs/MONITOR_AGENT.md)。原有已绑定采集端可继续上报，数据库保持 v23。
- file_read 按字节分页，按 next_offset 和新 request_id 继续。单独启用 logs 后可读容器、systemd 服务与本密钥任务的输出，默认 200 行。OpenAI 默认保留 Responses，?format=chat 返回 Chat Completions 格式及独立安全标注。

## 3.0.1 · 2026-12-21

- 采集、执行、结果读取分别授权，支持指纹复核、批量授权、锁定和撤销。锁库后停止复用无授权的手动 SSH 连接。v23 不自动授予权限。
- 补齐个人与工作空间服务密钥的权限同步、生命周期管理和批量清理。network_probe 可单独授权，保留 network 兼容值。
- 监控历史分别返回主机与分页的新鲜度，区分 SSH、凭据、心跳和 Docker 故障。补充 macOS 采样、devfs 过滤和安装前内存检查。
- 加入 Cloudflare DNS、Netcup SCP、阿里云 ECS、腾讯云 CVM 的变更提案、审批与回读校验。仅完成本地协议和隔离验证，详见[多云范围](docs/3.0.1/CLOUD.md)与[升级说明](docs/3.0.1/RELEASE.md)。

## 3.0.0 · 2026-12-21 · 双架构已发布

- P0 增加默认个人空间和团队隔离、子账号、邀请、自定义角色、服务密钥、动态只读授权、权限与令牌代次、平滑轮换。变更计划支持幂等提交、差异预览、影响分析、多人审批、时间窗、优先级、分批暂停和审计导出。
- P1 增加资产增量游标、SSE、依赖拓扑、四家云资源只读适配。修复快速监控退出导致后台采集无法恢复的路径，完善 Docker 状态、跨平台诊断与新鲜度。
- P2 增加期望配置版本、回退、固定诊断工作流、双栈故障建议、API 时间和错误指标、SQLite 单进程保护、加密备份校验和 CLI 参数保护。已冷备升级 r，未开启云写入。见[发布记录](docs/3.0.0/RELEASE.md)。
- [验证结果和性能](docs/3.0.0/TESTS.md) · [升级、容灾和回滚](docs/3.0.0/UPGRADE.md) · [待验证范围](docs/3.0.0/LIMITS.md)

## 2.9.0 · 2026-12-21 · 本地候选版

- 保留现有客户端密钥和 API v1，按主机及工具分配权限，支持密钥轮换。管理员可选择启用逐密钥、逐主机的无人值守 SSH。默认手动解锁。
- 引入 v21 增量迁移、审批与排队取消、幂等状态、超时与未知结果保护。数据库和项目发布等待子任务，容器变更核对实际状态。
- 修复 macOS 诊断、devfs 容量误报和断线恢复。新增每台主机的采集与告警策略、缺失读数说明、历史分页与半小时统计。
- 修复中文和 emoji 在 32 KiB 与分包边界的截断。输出分流、计数、脱敏和有界翻页。加强配置、密钥文件与终端共享保护。
- 保留 OpenAI、Gemini、MCP 和自建客户端接入，新增受限网络检查与 25 项工具的输入输出定义。新增连接、队列和调用统计。
- 更新移动端、权限、任务及历史界面。容器只读运行、禁用提权、添加来源标记与镜像摘要部署手册。[验证与限制](docs/2.9.0/TESTS.md)

## 2.8.1 · 2026-12-20

- 修复启用 `DynamicUser` 时服务私有目录导致上报进程无法读取采样数据的问题。运行管道只给同一动态用户开放，服务重启时自动重建。
- SQLite 本地首次部署允许显式指定一个已登记的跳板主机。跳板名称缺失、错误或不唯一时拒绝签发。

## 2.8.0 · 2026-12-20

- 多机总览改为可排序和筛选的主机表格。液位显示 CPU、内存和磁盘，去掉跨服务器合计。Docker 曲线只请求所选主机。
- 新增单机和批量部署独立 Agent，支持常规 Linux 和 NixOS 的 systemd 服务路径，分离本地采样和 HTTPS 上报。
- v20 暂存部署授权。首次有效采样写入后才确认安装与切换凭据。过期部署、撤销、主机地址变更及旧令牌都有独立检查。

## 2.7.0 · 2026-12-20

- Docker 内存和 CPU 使用堆叠面积图，支持检索、排行、单容器聚焦、固定读数、时间和用量坐标。浮层按可用屏幕高度分列，保留小容器和筛选后的总计。
- 多机总览、单机详情新增 7 天、14 天、30 天。v19 独立归档并回填可用历史。长周期按时间取样，显示实际时段和采样峰值。
- AI 只读历史查询支持近 30 天，超过一天使用小时汇总并标明内存峰值缺失。

## 2.6.0 · 2026-12-20

- 新登录默认进入「监控 → 多机总览」。先显示历史数据再增量同步，采集失败保留旧读数并标明状态。主机库按需加载，主入口 gzip 从 118.50 kB 降至 114.82 kB。
- 「账号与安全 → API 与客户端」提供 8 种配置模板、同源连接测试、按密钥筛选的调用记录、审批状态更新与结果查看。新增 `fleet_status` 和 `request_wait`，共 24 项工具。
- Turbo 需管理员重新验证，按密钥临时启用 5、15 或 30 分钟。到期、锁库、重启或主动关闭后恢复审批。旧申请不自动批准。终端重新授权后旧输入请求失效。

## 2.5.0 · 2026-12-20

- Google OIDC 和 GitHub 可在登录后解锁管理员凭据库。已启用 TOTP 时仅追加动态码。旧绑定需本人用本地密码登录一次，之后可直接使用单点登录。用户改名时自动重新封装。
- 新增 API 与客户端。支持 22 项工具、GPT Actions、OpenAI 与 Gemini 函数事件及 MCP。按主机和权限授予，默认审批，可对指定密钥开启直控。变更具有去重标识和审计。旧版升级不自动签发密钥。
- 合并主机库重复入口。侧栏只显示已连接的终端，命令片段按需读取，Compose 高风险操作从常用操作区分组移出。主入口 gzip 从 137.45 kB 降至 118.50 kB。

## 2.4.0 · 2026-12-20

- 身份登录与项目 GitHub App 使用不同的应用、授权状态及回调。未绑定身份可重新选账号。仓库和分支支持分页选择、筛选、重试与固定提交预览。
- 项目工作区按项目、环境、服务组织，密钥、来源和历史独立。服务使用独立 Compose 项目名并核对版本，保护已引用记录和运行中的发布。
- 增加 PostgreSQL 19 项目服务和可选单写主存储。旧 SQLite 默认原地升级到 v16。
- 减少会话活跃时间写入、隐藏页面轮询和重复列表刷新，限制容器分配器内存保留并增加任务与发布索引。

## 2.3.0 · 2026-12-19

- Docker 部署改为只读挂载 `opslink.toml`。旧实例请先按 [升级说明](UPGRADE.md) 迁移配置。增加 `--check-config`，缺少指定文件或校验失败时阻止启动。
- 账号密码与 TOTP 验证分步进行，支持取消和刷新恢复。账号不存在或密码错误时均拒绝登录。
- 「项目与密钥」支持 GitHub OAuth 授权、搜索仓库、选择默认分支、重新授权和断开。删除 Copilot 的 GitHub 浏览器令牌交换接口。
- Copilot 改用紧凑输入框和工具菜单。终端加号支持按分屏选择主机。全局增加浏览器全屏按钮。

## 2.2.0 · 2026-12-19

- 新增 Google OIDC 和 GitHub SSO 绑定与解绑，支持扫码更换或解绑 TOTP。可选择短时登录，后台轮询不会延长会话。
- 重排登录、主机、账号和主导航，统一深浅主题与移动端布局。监控增加多机筛选、资源排序、容器聚焦、断线与告警联动。
- 新增加密服务密钥库与 GitHub 项目发布。支持锁定提交、仅拉取、Compose 部署、历史复用和中断核实。
- 数据库升级至 v15。部署前请阅读 [升级与回滚](UPGRADE.md)。

## 2.1.0 · 2026-12-18

- 移除独立绘图页面，改为对话内生成、保存和下载图片。显式生图复用后台任务与用量记录，切页无需重发。
- 精简 AI 管理中心和对话输入栏。重排工作区、主机筛选、快捷切换、运维面板和移动端布局。
- 终端增加片段预览、常见凭据脱敏和单行命令填入。将共享与接管分开授权，并按主机和终端限制工具。
- 主动维护增加本地和 AI 巡检、严重级别升级、限频、历史与恢复记录。v14 新增持久化事件处理记录。

## 0.10.0 · 2026-12-18

- 增加 Docker 容器内 HAProxy 探针。授权目标绑定容器全 ID、启动时间、配置摘要与独立审批。服务端在重启后验证配置并自动复测，保留查证与回退依据。
- 增加上下文窗口与按需工具、压缩历史、用量与成本明细、来源卡片。SQLite 升级到 v10，兼容已有会话和监控记录。
- 集成 Nexus AI 专用协议选择、能力、价格、请求回执和额度。保留统一接口、直接 Gemini 和 OpenAI 兼容模型。
- Docker 依赖层排除应用版本变化，复用前端包缓存，仍由两台机器分别原生编译。详见 TEST_REPORT.md。

## 0.10.0-dev.1 · 先前开发记录

- 增加选择启用的 Linux、Docker、HAProxy 诊断、容器历史统计与限时采样。按管理员定义的内存口径比较活跃窗口，证据不足时停止。
- 限制 Agent 可申请的写操作。新增 HAProxy 单行补丁、SHA256 校验、预验证、备份、原子替换、独立反向补丁与受控主进程重载。原人工操作入口保留。
- 自动快照默认仅包含近期标量。用量面板分开显示供应商报告值和本地估计，缺少价格时费用未知。

- SQLite v9 持久化工具协议检查点、审批与执行关联、任务事件、证据和恢复队列。已执行但结果未知时停止。
- 新增会话任务面板、时间线、审批有效期、二次确认及控制按钮。收紧管理员归属、只读命令参数与文件检查。
- 升级时旧待审批项失效。查看 UPGRADE.md 和 TEST_REPORT.md 后再安排测试。
