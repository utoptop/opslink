# Copilot 2.0 验收记录

## 2026-12-21 · 3.0.0 双架构上线

[生产升级、数据核对与监控验证](docs/3.0.0/RELEASE.md) · [隔离测试](docs/3.0.0/TESTS.md) · [性能](docs/3.0.0/PERFORMANCE.md)

## 2026-12-21 · 2.9.0 本机隔离验收

[完整报告](docs/2.9.0/TESTS.md) · [性能原始读数](docs/2.9.0/benchmarks.json) · [遗留风险](docs/2.9.0/AUDIT.md)。本次未连接生产服务器，以下双架构与生产记录仅适用于历史版本。

## 2026-12-20 · 2.8.1

| 验收项 | 结果 |
|---|---|
| 后端 | `cargo test --locked --offline -- --include-ignored` 共 103 项通过，0 项跳过。 |
| 前端 | TypeScript、Vite 构建和 13 项 Chrome 回归通过。入口 gzip 114.91 kB，原有 SFTP、富文本异步包仍有体积提示。 |
| 总览 | [三台主机](docs/screenshots/2.8.1/fleet-three.png) · [排序和状态](docs/screenshots/2.8.1/monitor-home.png) · [手机](docs/screenshots/2.8.1/mobile-monitor-home.png)。覆盖 320 至 1360 像素宽度、按列排序、主机筛选、单机历史请求及 30 天图表。 |
| 部署操作 | [选择主机](docs/screenshots/2.8.1/agent-install.png) · [收到采样](docs/screenshots/2.8.1/agent-live.png)。截图使用隔离浏览器测试数据。已验证多选、等待首报、上报成功、轮换提示、保护已注册目标。 |
| 传输 | `scripts/monitor_agent_smoke.py --ssh` 使用回环 SSH 服务器，验证指纹及目标变化拒绝、标准输入投递、重复安装保护、失败替换保留旧凭据、在途撤销和探测。 |
| 安装器 | `scripts/monitor_installer_smoke.py` 使用隔离容器的 systemctl 替身，验证采样管道、真实 HTTP 上报、回滚和冲突处理。另用 Debian 12 的 systemd 验证单元及启动依赖。 |
| PostgreSQL 19 | 临时容器从 v16、v17、v18、v19 迁移至 v20。验证解绑、旧 Agent 无登录上报、改名保留、改端口失效、归档持久化和连接故障恢复。 |
| ARM64 正式层 | 三个 Linux Agent 经真实采集、登录锁库、退出、停服和未登录重启验收。通过 2.7.0 冷备升级至 2.8.1、重启、还原旧库，以及首次注册时缺失或错误跳板名称拒绝的检查。 |
| AMD64 正式镜像 | r 的隔离回环端口和内存数据目录。通过 30 天历史、超限拦截、Agent 安装权限及 HTTPS 检查、临时限权密钥、12 项工具、MCP、调用记录、Turbo 及撤销检查。已清理临时容器。 |
| 双架构发布 | 本机 Mac 构建 ARM64，utop 构建 AMD64。Docker Hub 上 `utoptop/opslink:2.8.1` 和 `latest` 均指向 `sha256:211231b69868d4878b8e5fcb3be98e8084e803f4c60e71630d8bc3664c7c46b9`。 |

### r 生产验收

- 停止 OpsLink 前检查在途任务。首次冷备 `/A/service-run/opslink/backups/pre-2.8.0-20261220T110113Z`，SQLite v19 → v20。2.8.0 在 r 上的首次安装因 systemd 私有目录使上报进程无法读取 FIFO，安装器撤回变更，保留失败记录。2.8.1 修正运行目录策略，支持明确指定单跳主机。
- 第二次冷备 `/A/service-run/opslink/backups/pre-2.8.1-20261220T111437Z`，回滚镜像 `utoptop/opslink:rollback-20261220T111437Z`。复核冷备校验和、Compose、TOML、SQLite 完整性、外键及原记录。ALi 在第二次冷备后注册，若还原该备份需为它重新注册。
- 用独立 SSH 权限通过标准输入投递安装包，ALi 经过 dm。r、dm、ALi 的采样和上报服务均为 active，已检查多用户启动依赖及采样和上报脚本校验和，服务重启计数均为 0。令牌文件属 root，权限 0600。仅本地采样进程带 Docker 补充组。
- 2026-12-20 11:15:40 UTC 再次只重启 OpsLink 容器。启动 38 秒时，新增登录会话 0，待注册 0。每台都有两份重启后新入库的样本，最后采样和心跳在同一秒。启动 71 秒时每台已有 4 份样本，新增登录会话仍为 0。第二份样本包含 CPU、内存、负载、磁盘、网络收发速率和运行中容器内存。

| 主机 | 首报时间 UTC | 距启动约 | 跨重启相邻样本间隔 | 运行容器有内存读数 / 运行 / 全部 |
|---|---|---|---|---|
| ALi | 11:15:49 | 9 秒 | 19 秒 | 7 / 7 / 7 |
| dm | 11:15:50 | 10 秒 | 17 秒 | 11 / 11 / 12 |
| r | 11:15:56 | 16 秒 | 18 秒 | 28 / 28 / 28 |

- 重启后服务健康，启动错误 0，未触发 OOM。150 条历史归档均可解析，覆盖 3 台主机。公网健康检查返回 2.8.1，入口为 `index-2mno4EoC.js`，监控与部署组件的 JS 和 CSS 校验和与本地相同。OpenAPI 24 个工具定义可用，匿名访问监控缓存、30 天历史、Agent 安装列表、客户端工具、调用记录及 MCP 均返回 401。
- 生产验证未使用管理员账号，也未结束他人会话。主动锁库、退出和撤销在 ARM64 隔离环境验证。三台 Agent 在锁库、退出及未登录重启后各自都有新增记录，撤销一台返回 401，其余两台继续写入。长时间断网时不缓存离线样本，恢复后提交新读数。详见[独立监控 Agent](docs/MONITOR_AGENT.md)。

## 2026-12-20 · 2.7.0

| 检查 | 结果 |
|---|---|
| 图表 | [内存悬停](docs/screenshots/2.7.0/docker-memory.png) · [跨月](docs/screenshots/2.7.0/docker-month.png) · [390px 手机](docs/screenshots/2.7.0/docker-mobile.png) · [53 个容器](docs/screenshots/2.7.0/tooltip-53.png)。Chrome 使用隔离测试数据。覆盖同名跨主机、断档分段、过滤后合计、键盘、固定、CPU 切换与浮层无滚动。 |
| 回归 | Rust `cargo test --locked --offline -- --include-ignored` 103 项通过。前端 TypeScript、Vite 构建和 12 项 Playwright 测试通过。入口 gzip 114.78 kB，SFTP 和富文本异步包仍有体积警告。 |
| 数据 | `scripts/history_smoke.py` 验证单机和多机 24h、7d、14d、30d，排除 31 天前样本，保留 128 和 256 KiB 容器。密集测试 2876 条记录按半小时存成 1438 条，清掉早于 24 小时的明细后，120 点查询覆盖首尾。 |
| PostgreSQL 19 | 临时实例升级 v16、v17、v18 至 v19，验证归档、原始采样过期、重启与断连恢复。模拟断连时进程按预期停止写入。 |
| 发布 | 本机 Mac ARM64、utop AMD64 构建。Docker Hub `utoptop/opslink:2.7.0` 和 `latest` 两个清单均为 `sha256:0404ec5436743ba2a2d798feb88bcdd1cd02d887b645906822b0bd0afc696aea`。 |
| ARM64 正式镜像 | `scripts/upgrade_smoke.py` 使用临时卷，完成 2.6.0 → 2.7.0 → 明细到期 → 重启 → 冷备还原 2.6.0，核对原登录、会话、密钥、项目、外键、两类历史接口。 |
| AMD64 正式镜像 | r 使用临时回环端口与隔离内存目录。30 天范围、非法范围、匿名拦截、临时限权密钥、12 项工具、MCP、调用记录、Turbo 与撤销均通过，随后清理临时容器。 |

### r 生产验收

- 在途任务检查后停止服务，冷备到 `/A/service-run/opslink/backups/pre-2.7.0-20261220T103631Z`，回滚镜像为 `utoptop/opslink:rollback-20261220T103631Z`。升级前后数据备份 SHA-256 校验通过，Compose 和 TOML 与冷备一致。
- SQLite v18 → v19，完整性、外键、旧数据数量和主键检查通过。3 台主机回填 147 条归档快照，全部含容器，单次最多 28 个容器。最早约 24.1 小时，归档数据约 1.38 MB。更早已过期的容器数据无法恢复。生产未注入模拟记录。
- 服务健康、重启 0 次、启动错误 0 条。启动约 50 秒后内存 5.82 MiB / 256 MiB，为单次读数。独立采集器和 Agent 数量均为 0，当时未有重启后的新采样，待管理员登录解锁后恢复 SSH 采集。
- 公网健康接口返回 2.7.0，入口为 `index-wnr_0RaR.js`，监控 JS 和 CSS 的 SHA-256 与本地一致。24 个 OpenAPI 定义可用。匿名访问监控缓存、30 天历史、客户端工具、MCP 以及调用记录均返回 401。生产未登录管理员账号。

## 2026-12-20 · 2.6.0

| 检查 | 结果 |
|---|---|
| 构建 | Mac ARM64 和 utop AMD64 构建并推送。Docker Hub `utoptop/opslink:2.6.0` 与 `latest` 均为 `sha256:bf21c03390972ac881d408477a1615dedab606152fd420f2cb4659ca684fe216`。 |
| Rust | `cargo test --locked --offline -- --include-ignored` 通过 100 项，0 失败，0 跳过。 |
| 前端 | `npm run build` 通过。主入口 349.46 kB，gzip 114.82 kB，上一版为 118.50 kB。SFTP、富文本异步块仍有大于 500 kB 的构建提示。修复测试中遮蔽配置生成函数的同名变量后，Chrome Playwright 10 项全部通过。 |
| 监控 | 先返回持久快照，再更新。延迟刷新、断网保留、回切内存预览、采样时间、过期和未采集、问题主机筛选和窄屏布局通过。[桌面](docs/screenshots/2.6.0/monitor-home.png) · [手机](docs/screenshots/2.6.0/mobile-monitor-home.png) |
| 客户端 UI | [配置与测试](docs/screenshots/2.6.0/clients.png)、[移动端](docs/screenshots/2.6.0/mobile-clients.png)、[审批](docs/screenshots/2.6.0/client-approve.png)、[调用记录](docs/screenshots/2.6.0/client-calls.png)和 [Turbo](docs/screenshots/2.6.0/client-turbo.png)。覆盖临时密钥隐私、同源探针、按密钥筛选、撤销、审批与不可确定的执行结果。 |
| 真实 CLI | `scripts/client_cli_smoke.py` 直接加载前端实际生成的模板。Codex CLI 与 Gemini CLI 各完成 11 次 MCP 调用，均核实权限、监控、SSH 审批与等待、限时终端控制、输出回读和拒绝。Antigravity CLI 通过配置导入与识别，未登录调用。模型为本机模拟流式响应，SSH 仅响应固定文本，未登录 ChatGPT 网页或使用付费模型。[详细记录](docs/CLIENT_CLI_SMOKE.md) |
| 协议专项 | `scripts/client_protocol_smoke.py --ssh` 通过。验证 OpenAI、Gemini、MCP 与 stdio，另含监控缓存、日志分页和脱敏、跨主机拒绝、Turbo 到期及提前关闭、锁库再解锁不恢复、重启、重复提交、终端控制重新授权、密钥撤销。 |
| 迁移 | PostgreSQL 19.0 临时实例通过 v16 和 v17 到 v18、SSO 迁移、保留客户端记录、双写者拒绝、断连和异常恢复。ARM64 正式镜像使用临时数据卷验证 2.5.0 → 2.6.0 → 重启 → 旧版冷备恢复，保留原绑定、项目、会话、密钥和操作模式。 |
| AMD64 隔离验收 | r 仅绑定临时回环端口与内存数据目录。HTTPS 配置下核对 24 个定义，HTTP 回环未携带 Secure Cookie，收到 401。使用独立的 HTTP 回环站点复测成功，覆盖 12 项限权工具、缓存监控、MCP、日志、Turbo 开关和撤销。已移除临时容器，正式站点仍使用 HTTPS。 |

### r 生产验收

- 冷备 `/A/service-run/opslink/backups/pre-2.6.0-20261220T085033Z`，旧镜像 `utoptop/opslink:rollback-20261220T085033Z`。SHA-256、原配置及 Compose 比对通过。SQLite v18 的完整性、外键和旧数据数量检查通过。
- 容器健康，重启 0 次，启动日志无报错。复查时内存 11.92 MiB / 256 MiB，单次读数不代表峰值。3 台主机均保有采样记录。生产未签发外部密钥、未开启 Turbo。
- 公网返回 2.6.0 与首页 `index-Do0E5K4o.js`。OpenAPI 公开 24 项定义，包含 `fleet_status`、`request_wait`。匿名访问调用记录、工具、MCP 和监控缓存均返回 HTTP 401。

## 2026-12-20 · 2.5.0

| 检查 | 结果 |
|---|---|
| 发布 | Mac ARM64、utop AMD64 构建。Docker Hub 上 `utoptop/opslink:2.5.0` 和 `latest` 均指向 `sha256:3d7111897002d4a8d60085cc3818b224b5db229aa08866948aa9a03da5216b62`。 |
| Rust | `cargo test --locked --offline -- --include-ignored` 通过 100 项，0 失败，0 跳过。 |
| 浏览器 | `npm run build` 成功，部分异步包仍超过 500 kB。Chrome Playwright 通过 10 项。查看[主机](docs/screenshots/2.5.0/fleet.png)、[客户端](docs/screenshots/2.5.0/clients.png)、[权限](docs/screenshots/2.5.0/client-scopes.png)、[窄屏](docs/screenshots/2.5.0/mobile-clients.png)、[单点登录动态码](docs/screenshots/2.5.0/sso-otp.png)和 [Compose](docs/screenshots/2.5.0/compose-project.png)。 |
| 接口与审批 | `scripts/client_protocol_smoke.py --ssh` 在隔离实例覆盖 OpenAI Responses 与 Chat Completions 函数事件、Gemini functionCall、远程 MCP 与 stdio、越权拒绝、撤销、审批与拒绝、重复请求去重、结果保密与重启。临时 SSH 服务与 WebSocket PTY 验证直控、共享输入和撤销。SSH 响应使用预设测试文本。 |
| 项目与 Compose | `scripts/projects_smoke.py --public --compose --client` 使用 GitHub 公开仓库固定提交，经工具预览、审批与 SSH 解包，未执行下载的代码。隔离 Compose 样例验证部署、替换、健康检查与清理。 |
| PostgreSQL 19 | `scripts/postgres_smoke.py` 在 19.0 验证 v16 至 v17、旧登录绑定解锁、第二写入者拒绝、异常停止恢复和断连退出。r 沿用 SQLite。 |
| 升级与回退 | ARM64 临时卷 `scripts/upgrade_smoke.py` 通过 2.4.0 → 2.5.0 → 重启 → 冷备恢复。已验证旧绑定在首次本地密码登录后自动迁移、生成权限 0600 的 SSO 密钥。AMD64 临时实例验证 22 项工具定义、匿名请求拒绝和 GitHub 授权请求的账号选择、权限、回调。 |

### r 部署复核

- 冷备 `/A/service-run/opslink/backups/pre-2.5.0-20261220T052935Z` 校验通过。回退镜像 `utoptop/opslink:rollback-20261220T052935Z`。Compose 与 TOML 逐字节一致，SQLite v17 完整性、外键及原数据数量检查通过。备份与线上均有 1 条 GitHub 登录绑定，项目密钥表均为空。
- 公网健康接口返回 2.5.0，入口为 `index-CCM7elfi.js`。OpenAPI 公开 22 项定义，服务器地址正确。未携带密钥访问工具列表和 MCP 均返回 401。复核时容器健康，0 次重启，启动日志无报错。未签发生产密钥。
- 旧版管理员绑定尚未封装，需本人完成一次本地登录。未代替用户完成真实 Google 或 GitHub 授权，也未使用用户的 ChatGPT、Gemini 或 Antigravity 账户发起端到端操作。接入步骤见[客户端说明](docs/CLIENTS.md)。

## 2026-12-20 · 2.4.0

| 检查 | 结果 |
|---|---|
| 构建发布 | Mac ARM64 和 utop AMD64。Docker Hub `utoptop/opslink:2.4.0` 与 `latest` 摘要一致，均为 `sha256:d08ed9e2758f8ed058cf026ad90c519adcbbcfdd90914c3510d56bd320efb654`。 |
| Rust | `cargo test --locked --offline -- --include-ignored` 通过 86 项，0 失败，0 跳过。包含临时 OpenSSL 密钥测试和 PostgreSQL 19 Docker 测试。 |
| 前端 | `npm run build` 成功，Vite 仍提示部分异步包超过 500 kB。Chrome Playwright 全部 9 项通过。覆盖[登录失败切换](docs/screenshots/2.4.0/login-switch.png)、[项目授权](docs/screenshots/2.4.0/github-create.png)、仓库与分支、项目环境、数据库、终端、Copilot 和移动端。 |
| GitHub | 测试检查表单目的地址和 Manifest、独立状态、旧标签页、PKCE、安装令牌、列表、过期及锁库。真实 r 上仅检查本地生成的登录授权 URL，确认 `read:user`、`select_account` 与回调地址。私有仓库列表及回调使用测试数据，未在用户账号上创建或安装应用。 |
| 公开源码和 Compose | `scripts/projects_smoke.py --compose --public` 通过。真实 GitHub 公开仓库固定 SHA，临时 SSH 传输并解包。无网络 Compose 样例通过首次发布、替换、健康检查与清理。未执行下载的源码。 |
| 项目 PostgreSQL | 官方 PostgreSQL 19 Alpine 镜像，部署、写入、内部网络、停启读回、`pg_dump` 与 `pg_restore --list` 通过。未做项目备份的完整恢复演练。 |
| 可选主存储 | `scripts/postgres_smoke.py` 使用 PostgreSQL 19.0。离线 SQLite 导入、重复导入拒绝、第二写入者拒绝、账号和记录重建、强制结束后恢复、缓存清理、删除、断连退出和重启通过。生产未切换。 |
| 升级与回退 | `scripts/upgrade_smoke.py` 在 ARM64、256 MiB 限额、临时卷下验证 2.3.0 → 2.4.0 → 重启 → 冷备回退。覆盖 v15/v16、完整性与外键、管理员登录、密钥与会话、项目和环境、历史保留与过期预览清理。r 上另用临时数据卷和一次性测试账号验收 AMD64。 |

### 性能与范围

`scripts/upgrade_smoke.py --benchmark` 在 Docker Desktop 使用相同容器限制和小型测试数据。完成初始化和写入，各做 5 轮预热，再做 50 轮顺序请求。每轮依次获取账号状态、主机、片段和项目。统计轮次总耗时和测试结束后一次 `docker stats` 读数。

| 版本 | 中位耗时 | P95 | 场景结束后内存 |
|---|---:|---:|---:|
| 2.3.0 | 3.13 ms | 4.36 ms | 62.41 MiB |
| 2.4.0 | 3.06 ms | 4.30 ms | 5.414 MiB |

这是本机短时样本。未测峰值内存、大规模仓库列表或长期生产负载。延迟差异很小。

### r 上线检查

首次验收按总行数比较发布表，发现少了一条记录并自动回退。核对 `pre-2.4.0-20261220T041727Z` 后确认仅有一条超过十分钟且没有任务的 `planned` 预览。2.3.0 和 2.4.0 启动都会清空未确认预览。原始备份已保存。验收改为核对所有实际发布的 ID、状态与任务引用，并在升级前拦截有效预览。专门在临时数据库加入一条过期预览和成功、失败、复核历史，确认只有预览被清理。

第二次升级冷备为 `/A/service-run/opslink/backups/pre-2.4.0-20261220T041830Z`。SHA-256、原配置、Compose、v16、SQLite quick_check、外键、用户、主机、SSO 绑定、仓库凭据、各业务表及未登录权限检查通过。内外网均返回 2.4.0 和 `index-glXd1JbH.js`。容器健康，重启 0 次，未发生 OOM。

## 2026-12-19 · 2.3.0 验收

| 检查 | 实测结果 |
|---|---|
| 后端 | `cargo test --locked --offline` 共 71 项通过。配置解析、部分凭据拒绝、错误信息脱敏、分步登录、会话隔离、OAuth 权限范围、凭据冲突保护及原有功能 |
| 前端 | TypeScript 与 Vite 生产构建通过。部分依赖压缩后仍有大于 500 kB 的体积提示 |
| Chrome | 8 组全部通过。含错误密码与未知账号、无 TOTP 直登、有 TOTP 独立步骤、刷新和取消挑战、重放拒绝、聊天附件、AI 工具、回到最新消息、原有运维流程 |
| 交互 | 实际进入和退出浏览器全屏，验证跨工作区保持。模拟 SSH WebSocket，确认终端加号取消不建连接、按主机名、地址和标签筛选、从指定分屏打开所选主机 |
| GitHub | 用测试配置验证授权请求、取消与重放，使用模拟仓库响应验证选择、默认分支和窄屏。未使用真实 GitHub 账号同意授权，未读取真实私有仓库。r 尚未配置 GitHub 或 Google 应用 |
| 配置迁移 | 模板与特殊字符、嵌套模型价格和诊断目标转换检查通过。第一次预检因远端暂存目录不同而未找到模板，在停机前拦截，显式指定模板后通过 |
| ARM64 | 实际缺少挂载时启动被拒绝。2.2.0 数据卷升级 2.3.0、重启、恢复冷备 2.2.0 后登录、会话与密钥记录都可用，v15 完整性和外键通过 |
| AMD64 | r 上临时卷读取独立 TOML，测试 GitHub 开关和 420 秒缓存，核对匿名接口拒绝。随后用实际迁移文件执行 `--check-config` 后再切换 |
| 生产 | 202 MB 冷备 SHA-256 复核通过，原 9 项配置一致，TOML 权限 0600，UID 65532，只读挂载，容器无旧版环境设置。数据库 v15、外键与 13 张业务表记录数检查通过。入口、Copilot、项目和终端共 7 个 JS/CSS 文件与本机一致。容器健康，验收时重启 0 次 |

### 2.3.0 界面预览（隔离数据）

[账号密码](docs/ai-upgrade/2.3.0/login.png) · [动态码](docs/ai-upgrade/2.3.0/otp.png) · [GitHub 授权](docs/ai-upgrade/2.3.0/github-connect.png) · [选择仓库](docs/ai-upgrade/2.3.0/github-repos.png) · [手机端选择仓库](docs/ai-upgrade/2.3.0/github-repos-mobile.png)

[Copilot 首页](docs/ai-upgrade/2.3.0/copilot.png) · [对话](docs/ai-upgrade/2.3.0/conversation.png) · [移动端](docs/ai-upgrade/2.3.0/mobile.png) · [终端选择器](docs/ai-upgrade/2.3.0/terminal-picker.png)

## 2026-12-19 · 2.2.0 验收

| 检查 | 结果 |
|---|---|
| Rust | `cargo test --offline --locked` 65 项通过，含身份绑定、Google 测试签名、密钥加密、计划失效、锁库和中断恢复 |
| 前端 | `npm run build` 类型检查和生产构建通过。Vite 仍提示部分分块超过 500 kB |
| Chrome | 8 组通过，覆盖短时 Cookie、双重验证、SSO 流程状态、密钥轮换、项目历史、主机筛选、移动布局，以及 Copilot、终端、Nexus 和审批重启恢复 |
| 监控 | 隔离数据检查 320 至 1560 像素、深浅主题、中英文、断线和重连、长挂载路径、13 与 53 个容器免滚动浮层 |
| GitHub | 公开示例 octocat/Hello-World 经 OpsLink、临时 SSH 到无网络 Linux 容器，完成拉取和解包。验证拒绝路径穿越、链接及子模块。私有令牌使用测试数据 |
| Compose | 真实 CLI 校验有效与无效 YAML。使用自写无网络服务在两个发布目录依次启动和替换同一项目，两次均健康，测试后已清理。未执行外部仓库的负载 |
| Mac ARM64 | 真实 2.1.0 冷备 → 2.2.0 v15 → 重启 → 冷备恢复 2.1.0 v14。新版本密钥、会话、策略持久化及数据库完整性和外键均通过 |
| r AMD64 | 先用只读容器及临时卷启动验证，再冷备生产数据并升级。v15、数据库快速检查、外键、10 张业务表记录数未减少、15 个受保护 GET 返回 401。匿名保存密钥、发布预览、登录方式修改均返回 401 |
| 线上资源 | 入口、监控和项目模块共 6 个 JS 与 CSS 文件的 SHA-256 与本地一致。服务健康，验收时重启 0 次 |
| 待外部配置 | r 保留原部署配置，缓存 1800 秒，两个 SSO 服务均未启用。未使用真实第三方应用账号、Cloudflare 令牌或私有仓库凭据 |

### 隔离环境界面记录

[登录](docs/ai-upgrade/2.2.0/signin.png) · [小屏登录](docs/ai-upgrade/2.2.0/signin-mobile.png) · [主机库](docs/ai-upgrade/2.2.0/fleet.png) · [浅色](docs/ai-upgrade/2.2.0/light.png) · [移动端](docs/ai-upgrade/2.2.0/mobile.png) · [账号安全](docs/ai-upgrade/2.2.0/security.png)

[多机总览](docs/ai-upgrade/2.2.0/monitor-desktop.png) · [单机详情](docs/ai-upgrade/2.2.0/monitor-host.png) · [小屏监控](docs/ai-upgrade/2.2.0/monitor-fleet-390.png) · [53 容器浮层](docs/ai-upgrade/2.2.0/monitor-tip-53.png) · [密钥库](docs/ai-upgrade/2.2.0/project-keys.png) · [项目历史](docs/ai-upgrade/2.2.0/project-history.png)

## 2026-12-18 · 2.1.0 验收

| 检查 | 结果 |
|---|---|
| `cargo test --offline --locked` | 57 项通过，含终端共享范围、主动维护去重、恢复与中断处理 |
| `npm run build` | 类型检查和 Vite 构建通过。部分依赖分块仍有大于 500 kB 的提示 |
| Playwright / Chrome | 5 组通过。覆盖图片切页与重载后恢复、终端片段脱敏与填入不执行、管理和策略保存、监控、附件、审批与重启恢复 |
| 本地 Nexus 二次回归 | 独立临时 Nexus 实例和模拟上游。验证普通聊天模型按能力切换到同一服务的图片模型，生成 1536×1024 请求一次，不带往轮私有内容，记录一条图片用量。Gemini 原生协议回归通过。未调用付费上游 |
| Mac 原生 ARM64 | `scripts/upgrade_smoke.py` 在临时卷中从真实 2.0.1 升至 2.1.0，验证 v13 → v14、重启后账号和会话、策略持久化、恢复 v13 冷备和旧版登录 |
| utop 原生 AMD64 | 在 r 的内存数据卷和回环端口独立启动，健康检查与匿名访问拦截通过 |
| r 生产 | 冷备 SHA-256 验证、v14 Schema、SQLite quick_check、外键和十张表记录数量检查通过。管理账号就绪，13 个受保护接口匿名访问返回 HTTP 401。静态资源含新功能。验收时 healthy，重启 0 次 |

发布索引为 `sha256:cbd80989a31dc87bd089580b9f4a1efb4ed4698a53bacd908830e4227fe10b80`，两个标签均已复核。生产环境未主动开启维护模式，未使用任何真实终端执行操作，未验证生产令牌的图片额度或权限。

## 2026-12-18 · 正式版 0.10.0

### 发布验收

- 同一 Buildx 构建器的两个原生节点分别编译。依赖预热后的 Rust 应用编译耗时为 Mac ARM64 约 46 秒、utop AMD64 约 68 秒，未计首次依赖、网络传输和推送。版本号脱离依赖缓存键，实际编译前恢复真实清单及锁文件。Docker Hub 两个标签解析到同一索引，已按摘要拉取验证。
- r 仅升级 OpsLink。首次冷备复制后进行额外的 SQLite 检查，空 WAL 令清单不符，保护流程在迁移前恢复了 0.9.4。重试时先检查源库再复制并校验哈希，成功切换。`quick_check` 返回 ok，`foreign_key_check` 无记录。用户、主机、模型配置、会话、消息、任务和提案计数均未减少。前端入口可读，匿名访问用量、会话与任务接口均为 401。健康检查通过，重启 0 次，无 OOM。
- `scripts/upgrade_smoke.py` 在匿名卷用旧版 0.9.4 创建账户及会话，验证 v8 → v9 → v10、重启、恢复原 v8 数据和旧版登录。此验证与生产冷备过程独立。

|镜像|SHA256|
|---|---|
|0.10.0 和 latest 索引|`0d5862264ab842852735b613263a9362490725ed1721e5f7312dea418c209610`|
|linux/amd64|`6555ba89c4c0cf509bcd8805262bdc8021fc54aec3c028df0130d69ab5f0470f`|
|linux/arm64|`f1ad9f20ee8f401bb7485201c90ce24844adf0f4943f6ca5ca763d6d78d137b3`|

### 回归与异常恢复

- `cargo test --locked --offline --no-fail-fast` 共 41 项通过。前端 TypeScript 和 Vite 构建通过，保留大包提示。`npm run test:ui` Chrome 4 项通过，覆盖断线重连、53 个容器、小屏幕、附件、审批断开后续跑、证据卡、切换模型和用量。`docker compose config --quiet` 通过。
- `scripts/docker_agent_e2e.py` 在本机通过受限 AsyncSSH 测试服务连接两个无外网的真实 Docker 容器。预设模型发出工具调用，34 条输入消息经压缩仍保留原始目标与限制。两个批准操作分别作用于配置和重启，单次任务共 4 次模型请求。先验证候选、备份并替换一行配置，`haproxy -c` 成功后仅标记磁盘生效。重启后服务端重新采样并核对配置、实例及日志，不依赖模型发起第二轮采样。
- 1 CPU、256 MiB 测试配置将 nbthread 由 12 调为 1，工作进程 RSS 目标 24576 KiB。两个窗口各 3 点，平均 29244 → 20946.67 KiB，连接数 4 → 4，新连接速率 9 → 9，HTTP 200，新增错误 0。复跑平均 29246.67 → 22494.67 KiB。两次均通过短窗口检查。首次宿主机 CPU 忙碌比例 10.8% → 41.7%，未隔离同期构建负载。无法据此判断长期内存泄漏、生产收益或 CPU 改善。
- 第一次批准前重启 OpsLink 后任务可恢复。相似名称 HAProxy-SNI 未变。待批期间替换同名容器，旧操作失败且新容器配置保持原状。另一次测试在第二次审批等待期重启 OpsLink，模拟新增错误日志，批准后重启命令成功，HTTP 200 且新增错误 1，最终 `partially_completed`，无自动回滚。
- `scripts/agent_e2e.py`、`scripts/docker_diagnostic_smoke.py`、`scripts/haproxy_smoke.py` 已验证主机 HAProxy 进程、配置漂移、回滚批准与拒绝、容器身份和只读诊断。`scripts/agent_faults.py` 覆盖 429、400、无效工具、等待超时、预算、取消暂停、历史重新生成和权限。SSH 握手阻塞约 15 秒后未产生写入审批。历史消息保留，重新生成建立独立任务。
- 相对下方旧版异常表，补测编号 9、11、26、40、51、52。编号 24 验证重叠游标与事件去重，尚未对网络包主动乱序。编号 46、47 属于尚未上线的联网工具。磁盘写满、跨浏览器竞争、双管理员并发及长稳试验仍未完整验证。测试中的运维模型由脚本控制，未对真实 dm 制造故障或验证模型自主根因分析的准确率。

### Nexus 协议验收

|环境|回执及结果|
|---|---|
|本机真实服务和模拟上游|Anthropic Messages、Gemini Generate、DeepSeek Chat 原生路由通过。Gemini 工具签名回放、OpenAI 兼容重试及未知 400 不重复发送通过。原生 Gemini 示例实报输入 100、输出 10，其中缓存 24、推理 3，未重复加总。|
|r 独立临时 OpsLink 和 Nexus、模拟上游|原生 DeepSeek Chat，HTTP 200，回执 `mode=native`，输入 44、输出 2，主机快照 0。|
|r 临时发布镜像和生产 Nexus、真实上游|指定令牌可读取 8 个模型，6 个 OpenAI、2 个 Gemini。额度、今日、本月及缓存接口可用。一次固定极短请求通过 OpenAI Responses，HTTP 200，回执 `mode=unified`，实报输入 561、输出 5，主机快照 0，耗时 2686 ms。原生路由 0，生产原生推理尚未通过。|

`scripts/nexus_native_smoke.py` 要求已拉取的发布索引摘要与显式模式。`--fixture` 使用临时网关和模拟模型。`--live` 仅接受原生路由，`--unified-live` 单独测试只有统一权限的令牌。两个真实模式均需明确授权并可能计费，测试实例使用临时数据卷和随机端口。脚本核对应用 ID、任务 ID、协议和实际模式。生产探测未保存 Provider、未提升权限、未发送主机数据。

### 固定样本与资源

32 个模拟容器，同一 `o200k_base` 本地分词器。自动注入部分由 2326 降至 74 Token，降幅 96.82%。系统消息整体由 2657 降至 716。未挂主机时自动快照为零。统计仅适用于指定输入，实际账单由上游决定。

|ARM64 / 256 MiB|空闲|单运维|并发 4|长历史|4 工具|结束后 2 秒|
|---|---|---|---|---|---|---|
|0.10.0 工作集 MiB|5.219|65.54|66.38|68.56|70.56|69.94|

Docker stats 单点采样，无 OOM 与重启，未测峰值。独立恢复用例在等待、恢复、结束时分别为 62.97、24.66、23.35 MiB，仅交付一次结果。使用下方复现命令时将开发镜像标签替换为 `opslink-test/copilot:0.10.0`。在已构建测试镜像和 debug 二进制且安装 asyncssh 的环境中追加 `python3 -IBu scripts/docker_agent_e2e.py`。Docker Desktop 中测试容器名须空闲。

## 阶段 0 · 以下为历史基线与早期验收

本机 Docker Desktop ARM64 以平台摘要 ccb72d108e5ea3d42ade0d3491e802866d45cc6b6c3b8b80b8b0914157bbc3d7 运行，health 返回 0.9.4。只读根、临时数据目录、256 MiB 无额外交换，模拟上游、真实 OpsLink API、Agent 推送 32 个容器。tiktoken o200k_base 统计收到的 system 2657 token，其中从 AUTO-INJECTED 后起算 2326。此为本地分词，非账单。docker stats 单点工作集与 CPU 如下，未测峰值，不能外推生产容量。

|版本|启动|单运维|四会话|长历史|四工具|结束 2 秒|OOM / 重启|
|---|---|---|---|---|---|---|---|
|0.9.4|4.605 MiB|63.38|64.89|66.08|66.58|66.58|否 / 0|

CPU 各点依次为 0、2.81、0.03、0.02、0.04、0.15%。最终网络收发 100 / 180 kB。已排除本机标记 latest 但实际为 0.1.0 的旧镜像。
## 阶段 1

cargo test --locked --offline --no-fail-fast 通过 35 项。npm run build、cargo build --locked --offline 及 npm run test:ui 通过，Chrome 4 项。首轮网页测试暴露取消提示不兼容，保留原取消标志后复测通过。

- 本地 russh 服务与 HTTP 模型桩跑通多轮原生 Gemini、并行工具、审批等待、强确认、双请求竞争、唯一写入、独立 sysctl 读回、签名与 Tool Result 一次配对、原会话两条消息、SSE 顺序与 Last-Event-ID。服务器模拟执行命令及返回值，未变更本机系统参数。
- Chrome 连接真实 OpsLink 进程，审批等待时重启服务，登录恢复原卡片并点击批准，SSH 指向本机关闭的端口。模型桩收到带原调用 ID 的失败结果，页面展示未确认解决，刷新未重发。其他三组覆盖原工作区、旧文本任务恢复与隔离 Nexus 协议回归。
- v8 表结构子集升级、故意制造 schema 冲突验证回滚、重复启动、审批超时、执行中断封存与 outbox 去重。未用任何生产库。完整 55 项异常矩阵尚未全部覆盖。

## 阶段 2 的隔离测试

下列结果使用开发目录的实装逻辑。名称 dm 是新建的测试记录。未读取真实 dm、r 或其他生产主机，也未使用真实外部模型。模型桩以固定协议发起工具调用和接收结果，验证服务端执行链及边界，不能证明模型具有独立判断根因的能力。

|项目|环境与结果|
|---|---|
|审批 A 分支|真实 Linux OpenSSH、HAProxy 3.4.9，测试容器 CPU 配额 1、内存 256 MiB。使用特设 nbthread 12 配置和 24576 KiB 工作进程 RSS 目标。先实际取样，只有超过目标才申请单行修改到 1。一次用户输入，配置与平滑重载两个不同的审批，五轮本地模型请求。新工作进程、配置、监听、错误数和前后 3 点采样通过。一次实测均值 26413.3 → 19668 KiB，平均并发 4 → 4，连接速率 9 → 9。加入文件冲突用例后再测 26412 → 21640 KiB，4 → 4，9 → 9.33。只代表原生服务短窗口，不能归因于单一参数，不能据此修改生产。|
|无需修改 B 分支|同一测试环境，另一个管理员目标为 65536 KiB，活跃窗口峰值 26392 KiB。模型桩故意申请重启，服务端拦截，零审批。|
|证据不足 C 分支|按原句“解决 dm 服务器 HAProxy 内存占用过高的问题。”发起请求。隔离 SSH 目标未授予 Docker daemon 访问权。模型桩发起五个基础和容器查询，任务部分完成、零审批。|
|文件安全|仅改 maxconn 64 → 32，创建后先重启后端再批准。单次写入、保留原备份、候选校验及读回通过，未重载时不报解决。分别拒绝与批准独立反向补丁。审批等待中插入其他编辑，旧版本失败并保留对方内容。另测候选非法、哈希变化、权限属主和反向恢复。|
|Runtime|普通用户级别 show info、show stat、show pools 成功，show activity 返回 unsupported。另一个隔离 operator 套接字允许活动查询。缺少套接字时不执行配置变更。PID 启动时钟变化被拦截。重载时旧套接字报告 PID 11，新进程为 32，改用发送者凭据后正确识别。|
|Docker|在 Mac Docker Desktop 上启动两个临时 Linux 容器，名称分别以 HAProxy 和 HAProxy-SNI 结尾。未配置健康检查时初次模板解析失败，改用 index 后分别取得 18.75、20.21 MiB。未返回测试环境变量。删除重建后旧 ID 查询失败。历史单测保留 256 KiB，并在实例变更处截断。未贯通宿主机 PID 映射、真实 Docker 管理器及 SSH 上的完整变更闭环。|
|变更后核验|最后一轮加入本机 HTTP、日志增量和 CPU 后，RSS 均值 26356 → 19588 KiB，平均连接 4 → 4，速率 9.33 → 9，宿主机 CPU 忙碌比例 0.6% → 0.2%，HTTP 200，新增错误行 0。另测闭端口、新增错误行与轮转，原始日志未回传。该本机端点为测试 HAProxy 直接返回，未检验下游业务。|
|真实镜像迁移|`scripts/upgrade_smoke.py` 仅用本机缓存的 0.9.4 摘要及当前 ARM64 测试镜像。创建两个空匿名卷和临时管理员、会话。停机复制卷，原卷升级 v9 后二次启动，备份卷恢复旧版登录。v8、v9、重启 v9、回退 v8 的 SQLite integrity_check 与 foreign_key_check 均正常，会话 ID 未变。未覆盖带有生产密钥、多用户和大量历史数据的实际库。|
|回归|Rust 39 项通过。Chrome 工作区、重启计量、隔离网关与审批 4 项通过。曾发现失败请求的估算误计入实报，修正后保留原断言 33 输入、7 输出。已通过 cargo build、npm run build、docker compose config --quiet 和 Python Ruff E4/E7/E9/F 检查。|
|故障注入|`scripts/agent_faults.py` 在真实本地 HTTP 后端注入 429 后成功、400、缺失调用 ID、损坏 JSON、空回答、参数过长、超大模型 SSE、未允许的 Shell、循环、轮数上限、跨主机、暂停后手动恢复、取消、工具数、活动时限、输出、总 Token 和费用预算。越界主机已从完成改为部分完成。viewer 的列表、详情、操作、事件流均被拒绝。|

## 任务书异常编号核对

这是覆盖范围记录，非逐项通过证书。部分覆盖和未测项均保留验收要求。

|覆盖范围|任务书编号|
|---|---|
|已有自动测试或隔离实测|1、2、4、5、8、10、15–19、25、27、29、30、32–39、41–45、48、50、54、55|
|部分覆盖|3 与 4 共享过期路径。6 使用并发 HTTP 代替两台浏览器。7 已测试单实例竞争和 outbox 去重。9 测重建后旧 ID，不含真实审批中的重建。12–14、31 测崩溃状态封存。20 测 ID 保留和缺失，未人为串换有效 ID。21 已测大模型帧，工具结果仍需压力测试。22 迁移失败已测，执行期间磁盘填满未测。23 恢复去重。28 断流与刷新。40 只改盘不激活、重载验证失败均未报成功。49 viewer 被阻，缺双管理员并发。53 仅短压。|
|未覆盖|11、24、26、46、47、51、52。尚未测试长稳运行、全套文件格式、真实上游推理质量、真实 dm 同构全流程、非回环外部业务、轮转日志衔接和实际服务错误率。|

### 复现入口

仓库根目录执行，测试数据与正式部署隔离。Chrome 用例还需要原项目已有的本地网关联调依赖。仅使用本机 Docker Desktop 的测试标签。临时 Python 环境需要 tiktoken 及其 o200k_base 字典。

```sh
(cd web && npm run build)
cargo build --locked --offline
cargo test --locked --offline --no-fail-fast
(cd web && npm run test:ui)
python3 -I -B scripts/agent_faults.py
docker --context desktop-linux build -f scripts/Dockerfile.copilot-test --target haproxy -t opslink-test/haproxy:local scripts
docker --context desktop-linux build -f scripts/Dockerfile.copilot-test --target sshd -t opslink-test/sshd:local scripts
python3 -I -B scripts/docker_diagnostic_smoke.py
python3 -I -B scripts/agent_e2e.py
docker --context desktop-linux run --rm --pull=never --read-only --network none --memory 256m --cap-drop ALL --security-opt no-new-privileges --user 65532:65532 --tmpfs /tmp:rw,mode=1777 --mount type=bind,source="$PWD/src/ai",target=/work/src/ai,readonly --mount type=bind,source="$PWD/scripts",target=/work/scripts,readonly opslink-test/haproxy:local python3 -I -B /work/scripts/haproxy_smoke.py
docker compose config --quiet
docker buildx build --builder hybrid --platform linux/arm64 --load -t opslink-test/copilot:0.10.0-dev.1 .
python3 scripts/copilot_bench.py opslink-test/copilot:0.10.0-dev.1
python3 scripts/copilot_bench.py opslink-test/copilot:0.10.0-dev.1 --recovery
python3 -I -B scripts/upgrade_smoke.py
```


## 早期开发镜像的实测对照

本机 Mac 构建的 linux/arm64 镜像 `opslink-test/copilot:0.10.0-dev.1`，平台 manifest `sha256:3c503b5a6ffaf8523e40ed4570fc0ca05eff19267cbcb06064788a3f52a75a93`。仅本地加载，未推送，未构建 amd64。健康接口返回 0.10.0-dev.1。与阶段 0 使用同一固定样本、模型桩、内存和交换限制。默认关闭增强诊断，普通工具定义数已变化。系统文本不包含工具 schema、历史或输出。分词为本地 o200k_base 结果，非供应商账单。

|版本|自动快照 Token|系统消息 Token|空闲 MiB|单运维|并发 4|长历史|4 工具|结束后 2 秒|
|---|---:|---:|---:|---:|---:|---:|---:|---:|
|0.9.4|2326|2657|4.605|63.38|64.89|66.08|66.58|66.58|
|0.10.0-dev.1|74|580|5.395|44.64|47.55|51.03|51.78|52.03|

- 快照减少约 96.8%，系统消息减少约 78.2%。CPU 观察值依次为 0、0.15、0.20、0.12、0.08、0.29%。最终网络收发约 100 / 163 kB。未 OOM，无异常重启。单轮空闲样本比基线高 0.79 MiB。不同时间的采样、分配器和冷启动均影响结果，无法归因为某一优化，未测峰值或长稳。
- 额外以 Docker 匿名卷运行等待审批、主动重启、登录、单击批准和回注测试。等待审批 43.36 MiB，恢复时 23.54 MiB，结束后 24.09 MiB。SSH 指向本机关闭端口，唯一的失败执行 ID 与模型桩收到的结果一致，任务标记部分完成。该组独立测量，无旧版等价流程。
