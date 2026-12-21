# 开发进度

## 3.0.0 · 2026-12-21 · 双架构已发布

- P0 增加默认个人空间和团队隔离、子账号、邀请、自定义角色、服务密钥、动态只读授权、权限与令牌代次、平滑轮换。变更计划支持幂等提交、差异预览、影响分析、多人审批、时间窗、优先级、分批暂停和审计导出。
- P1 增加资产增量游标、SSE、依赖拓扑、四家云资源只读适配。修复快速监控退出导致后台采集无法恢复的路径，完善 Docker 状态、跨平台诊断与新鲜度。
- P2 增加期望配置版本、回退、固定诊断工作流、双栈故障建议、API 时间和错误指标、SQLite 单进程保护、加密备份校验和 CLI 参数保护。已冷备升级 r，未开启云写入。见[发布记录](docs/3.0.0/RELEASE.md)。
- [验证结果和性能](docs/3.0.0/TESTS.md) · [升级、容灾和回滚](docs/3.0.0/UPGRADE.md) · [待验证范围](docs/3.0.0/LIMITS.md)

## 2.9.0 · 2026-12-21 · 本地候选版，未部署

- P0 按用户、密钥、主机和操作权限复核，增加无人值守 SSH 委托、密钥轮换、排队和取消、重启恢复及远程结果校验。
- P1 修复 Darwin 命令兼容、虚拟挂载误告警、陈旧状态与 UTF-8 截断，验证断线恢复。
- P2 扩展到 25 个工具。补充网络检查、历史查询与统计、任务和授权 UI、v21 迁移、镜像来源和冷备演练。
- [源码审计](docs/2.9.0/AUDIT.md) · [验收和未验证项](docs/2.9.0/TESTS.md) · [升级与回退](docs/2.9.0/UPGRADE.md)

## 2026-12-20 · 2.8.1 已部署

- 「监控 → 多机总览」改为可搜索、按列排序的主机列表，CPU、内存和磁盘使用动态液位。移除多机合计，Docker 历史图仅请求所选主机。
- 「部署 Agent」支持单台和多台部署。SSH 指纹校验后通过标准输入投递安装包，首份有效采样与凭据切换同时提交。新增 v20 部署记录和过期清理。2.8.1 修复 systemd 私有运行目录问题，支持 SQLite 首次注册时明确指定单跳主机。
- 本机 Mac ARM64 与 utop AMD64 发布 `utoptop/opslink:2.8.1` 和 `latest`。r 冷备后完成升级，保留 SQLite。ALi、dm、r 均已部署独立 Agent，不依赖管理员解锁采集。再次重启 OpsLink 后 71 秒内，新增登录会话 0，每台新增 4 条样本。46 个运行容器均有内存读数。
- Rust 103 项和 Chrome 13 项通过。锁库、退出登录、重启及单机吊销在隔离环境验证。长时间中断不补录离线读数。[部署说明](docs/MONITOR_AGENT.md) · [实测记录](TEST_REPORT.md)

## 2026-12-20 · 2.7.0 已部署

- 「监控」增加可筛选的 Docker 内存和 CPU 堆叠图。底部只保留时间刻度。读数浮层支持多列、固定和键盘操作，验证 53 个容器及 KiB 级读数。
- 多机总览、单机详情和 AI 主机历史查询支持最长 30 天。高频记录按原配置保留，独立的半小时归档按需回填。图表注明实际可用时段与采样峰值。
- 103 项 Rust 测试及 12 项 Chrome 回归通过。SQLite 与 PostgreSQL 19 通过迁移、过期清理及重启验收。
- Mac ARM64 和 utop AMD64 已推送 `utoptop/opslink:2.7.0` 与 `latest`。r 冷备后完成升级，3 台主机回填 147 条归档。SSH 采集恢复需要管理员首次解锁。[验收记录](TEST_REPORT.md)

## 2026-12-20 · 2.6.0 已部署

- 新登录默认进入「监控 → 多机总览」。先显示历史数据再增量同步，采集失败保留旧读数并标明状态。主机库按需加载，主入口 gzip 从 118.50 kB 降至 114.82 kB。
- 「账号与安全 → API 与客户端」提供 8 种配置模板、同源连接测试、按密钥筛选的调用记录、审批状态更新与结果查看。新增 `fleet_status` 和 `request_wait`，共 24 项工具。
- Turbo 需管理员重新验证，按密钥临时启用 5、15 或 30 分钟。到期、锁库、重启或主动关闭后恢复审批。旧申请不自动批准。终端重新授权后旧输入请求失效。
- Mac ARM64 与 utop AMD64 已发布，`utoptop/opslink:2.6.0` 和 `latest` 均为 `sha256:bf21c03390972ac881d408477a1615dedab606152fd420f2cb4659ca684fe216`。
- r 保留 SQLite，v17 升级到 v18。冷备 `/A/service-run/opslink/backups/pre-2.6.0-20261220T085033Z`，回退镜像 `utoptop/opslink:rollback-20261220T085033Z`。配置不变，升级后健康检查和完整性校验通过。
- Rust 100 项和 Chrome 10 项回归通过。Codex 与 Gemini CLI 经实际配置各完成 11 次工具调用，使用本机模拟模型和临时 SSH。Antigravity CLI 通过配置导入。见[验收记录](TEST_REPORT.md)。

## 2026-12-20 · 2.5.0 已部署

- Mac 和 utop 双架构发布完成，`utoptop/opslink:2.5.0` 与 `latest` 均为 `sha256:3d7111897002d4a8d60085cc3818b224b5db229aa08866948aa9a03da5216b62`。r 冷备 `/A/service-run/opslink/backups/pre-2.5.0-20261220T052935Z`，回退镜像 `utoptop/opslink:rollback-20261220T052935Z`。
- r 保留 SQLite，升级到 v17。健康、配置、原数据及公网接口检查通过，未签发外部密钥。100 项 Rust 测试、10 项浏览器测试通过。详见[验收记录](TEST_REPORT.md)。
- Google OIDC 和 GitHub 可在登录后解锁管理员凭据库。已启用 TOTP 时仅追加动态码。旧绑定需本人用本地密码登录一次，之后可直接使用单点登录。用户改名时自动重新封装。
- 新增 API 与客户端。支持 22 项工具、GPT Actions、OpenAI 与 Gemini 函数事件及 MCP。按主机和权限授予，默认审批，可对指定密钥开启直控。变更具有去重标识和审计。旧版升级不自动签发密钥。
- 合并主机库重复入口。侧栏只显示已连接的终端，命令片段按需读取，Compose 高风险操作从常用操作区分组移出。主入口 gzip 从 137.45 kB 降至 118.50 kB。

## 2026-12-20 · 2.4.0 已部署

- `utoptop/opslink:2.4.0` 和 `latest` 均为 `sha256:d08ed9e2758f8ed058cf026ad90c519adcbbcfdd90914c3510d56bd320efb654`，Mac 原生 ARM64，utop 原生 AMD64。
- r 保持 SQLite v16。完整冷备 `/A/service-run/opslink/backups/pre-2.4.0-20261220T041830Z`，旧镜像 `utoptop/opslink:rollback-20261220T041830Z`，配置和 Compose 无改动。首轮自动回退过程与验证范围见[验收记录](TEST_REPORT.md)。

- 身份登录与项目 GitHub App 使用不同的应用、授权状态及回调。未绑定身份可重新选账号。仓库和分支支持分页选择、筛选、重试与固定提交预览。
- 项目工作区按项目、环境、服务组织，密钥、来源和历史独立。服务使用独立 Compose 项目名并核对版本，保护已引用记录和运行中的发布。
- 增加 PostgreSQL 19 项目服务和可选单写主存储。旧 SQLite 默认原地升级到 v16。
- 减少会话活跃时间写入、隐藏页面轮询和重复列表刷新，限制容器分配器内存保留并增加任务与发布索引。

## 2026-12-19 · 2.3.0 已部署

- 登录分步、项目授权、Copilot 布局、终端选择器及全屏已上线。r 采用 `/A/service-run/opslink/opslink.toml`，只读挂载到 `/etc/opslink/opslink.toml`。原配置 9 项逐项核对一致。
- Mac 构建 linux/arm64，utop 构建 linux/amd64。`utoptop/opslink:2.3.0` 和 `latest` 已指向 `sha256:9b686751f64d7521555bcd7382caa9f6dea7e749396106f9e8c3bcee55555638`。
- 完整冷备 `/A/service-run/opslink/backups/pre-2.3.0-20261219T045343Z`，回退镜像 `utoptop/opslink:rollback-20261219T045343Z`。使用备份中的原版环境文件、Compose 和数据恢复，见 [回退说明](UPGRADE.md)。
- 通过 71 项 Rust 测试、8 组 Chrome 回归以及双架构验收。第三方应用保留未配置状态。部署者按 [GitHub 配置](docs/PROJECTS.md) 一次性配置后，用户即可授权。详见 [测试和界面截图](TEST_REPORT.md)。

## 2026-12-19 · 2.2.0 已部署

- 完成账号绑定与解绑、短时登录、监控重排、项目与密钥管理。登录说明见 [认证配置](docs/AUTHENTICATION.md)，GitHub 发布流程见 [项目与密钥](docs/PROJECTS.md)。
- Mac 原生构建 linux/arm64，utop 原生构建 linux/amd64。`utoptop/opslink:2.2.0` 与 `latest` 均为 `sha256:10bfc42bfacdb1077a9e7ee1c74811017fdbdc50e36d155e456ff67fdbc3174b`。
- r 数据库已升级到 v15，服务健康，旧部署配置未更改。冷备位于 `/A/service-run/opslink/backups/pre-2.2.0-20261219T041813Z`，原镜像保留为 `utoptop/opslink:rollback-20261219T041813Z`。回退需要同时恢复数据与原镜像，详见 [升级与回滚](UPGRADE.md)。
- [验收与界面截图](TEST_REPORT.md) 包括 65 项 Rust 测试、8 组 Chrome 回归、公开仓库拉取、隔离 Compose 更新、迁移回退及上线复核。Google 与 GitHub 登录待部署者配置应用，未在生产绑定身份或写入服务令牌。

## 2026-12-18 · 2.1.0 已部署

- 主机库、快捷切换、Copilot 与 AI 管理中心已重排。终端增加脱敏预览，用户可将代码填入命令栏。生图结果保存在会话内。主动维护由后台跟踪告警升级和恢复，默认关闭。
- 已通过 57 项 Rust 测试、5 组浏览器回归、隔离 Nexus 生图链路、双架构启动和迁移回退演练。详见 [验收记录](TEST_REPORT.md)。
- `utoptop/opslink:2.1.0` 和 `latest` 指向 `sha256:cbd80989a31dc87bd089580b9f4a1efb4ed4698a53bacd908830e4227fe10b80`。r 已从 2.0.1 切换至 2.1.0。完整冷备与旧版镜像的回滚标记为 `20261218T145059Z`。数据库 v14 检查通过。
- 生产验收时没有已标注图片生成能力的模型。首次生图会尝试同步同服务模型。实际使用取决于上游可用模型和授权。未调用生产推理或更改路由。

[主机库](docs/ai-upgrade/2.1.0/hosts.png) · [对话生图](docs/ai-upgrade/2.1.0/chat.png) · [AI 管理中心](docs/ai-upgrade/2.1.0/admin.png) · [终端助手](docs/ai-upgrade/2.1.0/terminal.png) · [主动维护](docs/ai-upgrade/2.1.0/maintenance.png)

以上截图使用隔离测试数据。

## 2026-12-18 · 0.10.0 已发布

- `utoptop/opslink:0.10.0` 与 `latest` 的多平台索引为 `sha256:0d5862264ab842852735b613263a9362490725ed1721e5f7312dea418c209610`。utop 构建 linux/amd64，本机 Mac 构建 linux/arm64。r 从 0.9.4 升级，保留既有挂载和资源限制。切换后容器健康，数据库 v8 经 v9 升至 v10，完整性、外键和原有主要表记录数检查通过。
- 首次停机后 SQLite 检查产生空 WAL，备份文件清单校验阻止切换，旧服务已自动恢复。将 SQLite 检查提前至复制前，第二次完整冷备、校验与升级通过。回滚点标记 `20261218T035802Z`。回退必须同时恢复冷备和对应旧镜像，步骤见 [升级与回滚](UPGRADE.md)。
- 阶段 2 的容器补丁与独立重启审批、重启续跑、自动复测已在本机真实 HAProxy 容器通过。替换容器后旧审批失败，重启后新增一行错误即使 HTTP 200 仍为 partially_completed。阶段 3 的上下文、用量、成本及引用已接入主对话。固定样本自动快照由 2326 降至 74 Token。详见 [验收记录](TEST_REPORT.md)。
- r 上的隔离发布实例与真实 Nexus 网关已用指定令牌完成一次统一 Responses 调用，HTTP 200，有匹配回执。生产令牌可见 8 个模型，均无原生路由。隔离的真实 Nexus 程序连接模拟上游完成 native DeepSeek Chat。未向生产 OpsLink 保存测试令牌或新增 Provider，未修改 Nexus 权限。
- 下一步为专用令牌增加 `native` 后重跑原生短测。Gemini 还需 `generate`。r 未开启增强诊断，真实 dm 验收需授权主机 UUID、容器路径、内存目标、健康探针及维护窗口。先在只读模式核对基线，再分别审批变更与重启。仍需覆盖真实多浏览器竞争、落盘失败、网络乱序及长时间负载。本次不将 55 项全部计为通过。

### 本轮变更文件

|范围|路径|
|---|---|
|诊断和模型|`src/ai/{context.rs,diagnostic.py,diagnostics.rs,meter.rs,mod.rs,nexus.rs,providers.rs,tools.rs}`|
|任务和计量|`src/api/{ai,approval,engine,mod,routing,runs,usage}.rs`、`src/db/mod.rs`、新增 `src/db/v10.sql`。本轮正式发布包含早前的 `src/db/v9.sql`|
|前端|`web/src/components/{AgentPanel,AiSettingsModal,AiWorkspace,Attachments,RichMessage,UsagePanel}.tsx`、`web/src/types/index.ts`、`web/src/nine.css`|
|回归|`tests/{copilot_recovery,phase3_integration}.rs`、`web/tests/workspace.spec.ts`、`scripts/{agent_e2e,agent_faults,copilot_bench,docker_agent_e2e,nexus_native_smoke,upgrade_smoke}.py`|
|构建与部署|`Dockerfile`、`Cargo.toml`、`Cargo.lock`、`web/package.json`、`web/package-lock.json`、`.env.example`、`.dockerignore`、`.gitignore`、`docker-compose.yml`|
|文档|`README.md`、`CHANGELOG.md`、`COPILOT_API.md`、`IMPLEMENTATION_PLAN.md`、`DEVELOPMENT_PROGRESS.md`、`ARCHITECTURE.md`、`TEST_REPORT.md`、`UPGRADE.md`|

## 0.10.0 · 阶段 2 与阶段 3 本轮进度

- Docker 目标可显式选择在容器内运行固定探针。真实容器与受限 SSH 夹具已覆盖独立审批、OpsLink 重启恢复、配置哈希、重启后新启动时间、负载对照、HTTP 与增量日志检查。同名容器被替换时旧审批失效。容器复测由服务端发起，模型不再需要额外请求采样。
- 阶段 3 已接入上下文窗口、用户指令保留、受限历史摘要、稳定工具顺序、结果去重与容器分页。用量按任务、会话、UTC 日期和模型聚合，支持请求轨迹、费用估计、缓存读写、推理明细及证据查看。新增 v10 迁移，保留 v9 的执行与审批记录。
- Nexus AI 接入沿用独立 Provider。自动识别协议、读取能力与令牌剩余额度，使用本地确定的端点，保留旧统一接口和非 Nexus 模型。不同供应商的用量、价格与缓存项目允许为空。
- 容器测试的模型发出预设请求，目标和流量均为测试数据。未修改真实 dm 或 HAProxy 配置。通用文件修改、多实例协同、外部搜索及长期负载验证仍开放。后文是历史阶段记录，发布和验收以本轮结果为准。


## 阶段 0 与阶段 1

审计见 ARCHITECTURE.md，基线和回归见 TEST_REPORT.md。阶段 1 的审批续跑主路径已经通过本地集成验收。仍需完善多步骤规划质量、子任务调度、长任务故障注入、未知执行的主动只读核对、服务端语义去重和精确预算。普通请求保留 success，带主机的新任务使用 completed 等状态。账号解锁后恢复加密任务。高风险操作需要二次确认。未知结果禁止重新领取。

- 后端新增 src/api/engine.rs、src/api/approval.rs 和 src/db/v9.sql。调整 src/api/{ai,mod,runs,ops}.rs、src/ai/{providers,attachments,redactor,tools}.rs、src/db/{mod,models}.rs、src/main.rs。
- Web 新增 web/src/components/AgentPanel.tsx，调整 AiWorkspace.tsx、TaskAndRouting.tsx、web/src/lib/api.ts、web/src/types/index.ts、web/src/nine.css。
- 测试涉及 tests/phase3_integration.rs、tests/copilot_recovery.rs、web/tests/workspace.spec.ts、scripts/copilot_bench.py。
- 运维与说明涉及 .env.example、docker-compose.yml、README.md、ARCHITECTURE.md、IMPLEMENTATION_PLAN.md、DEVELOPMENT_PROGRESS.md、TEST_REPORT.md、UPGRADE.md、CHANGELOG.md、COPILOT_API.md。

本轮保持本地验证。未修改生产主机、Nexus AI 或生产镜像。最终本机 ARM64 镜像、256 MiB 前后数据、v8 至 v9 实际镜像迁移重启及 v8 冷备恢复结果均见 TEST_REPORT.md。

## 阶段 2 · 已交付的受限范围

当前版本 0.10.0-dev.1，未发布。阶段 0 和阶段 1 主路径通过，阶段 2 在隔离环境覆盖三条结论分支，完整阶段验收仍开放。没有推送镜像或变更真实目标。当前构建从 v8 升级到 v9，阶段 2 沿用同一未发布迁移，包含用量估算、费用、证据与检查点字段，未引入 v10。

1. Linux 进程 /proc 与 cgroup、内存压力、容器安全 inspect、stats、进程归属、精确历史、HAProxy 四个只读 Runtime 命令、配置摘要、采样和统计已通过调度器注册。诊断需显式开启，未配置目标时安全失败。
2. 单行 HAProxy 数值变更以版本和差异绑定。单独批准补丁、单独批准重载、单独批准回滚。PID、文件哈希与容器标识变化时停止，缺少健康或负载证据时不将修复标成成功。真实服务 + 脚本化模型覆盖修复、无需修改和证据不足。模型桩不评估自然语言推理。详见 TEST_REPORT.md。
3. 循环保护、失败工具、预算、暂停、恢复、权限和重启新增故障注入。紧凑快照、估算与实报分离是现阶段基础资源保护，阶段 3 其余工作尚未验收。浏览器增加审批范围、摘要、主机范围恢复与请求明细。

### 本阶段实际涉及的文件

- 新增 `src/ai/diagnostics.rs`、`src/ai/diagnostic.py`、`src/ai/config_patch.py`、`src/ai/haproxy_reload.py`，接入 `src/ai/mod.rs`、`src/ai/tools.rs`、`src/api/monitor.rs`。更新 `src/api/{approval,engine,runs,ai}.rs`、`src/ai/providers.rs`、`src/db/{mod.rs,v9.sql}`、`src/monitor/engine.rs`。
- 更新 `web/src/components/{AgentPanel,AiWorkspace}.tsx`、`web/src/types/index.ts`、`web/tests/workspace.spec.ts`、`tests/phase3_integration.rs`。版本文件为 `Cargo.toml`、`Cargo.lock`、`web/package.json` 和 `web/package-lock.json`。
- 新增 `scripts/{agent_e2e,agent_faults,haproxy_smoke,docker_diagnostic_smoke,upgrade_smoke}.py`、`scripts/Dockerfile.copilot-test`，更新 `scripts/copilot_bench.py`。同时更新 `Dockerfile`、`docker-compose.yml`、`.env.example`、`README.md`、`CHANGELOG.md`、`COPILOT_API.md` 及五份持续交付文档。

### 未通过项与继续开发入口

- 下一轮先验收更完整的业务健康与历史来源。当前已核验资源状态、配置、监听、本机 HTTP 状态、增量日志错误行数与 CPU 对照。外部依赖、服务错误率的统计判定和轮转后的日志衔接未实现。内存分类依赖明确的量化目标，尚无完整自动根因工作流、独立长期进程时间序列、系统级 OOM 日志及多格式补丁。批量修改、Nginx、通用 systemd 文件、TOML、YAML、JSON、INI 与 AI 服务级 Compose 变更尚未实现。不要放宽任意命令以替代。
- 本机 Docker Desktop CLI 测试与 SSH 内 Linux 测试分开进行。隔离的 sshd 环境没有受控的独立 Docker daemon、业务历史与宿主机 PID 命名空间，不能证明同一 SSH 路径上的容器级全流程。下一步应以隔离 Linux VM 或独立测试主机部署真实容器和同名近似目标，核对真实 cgroup、身份绑定、变更后业务端口及日志。不要把生产 Docker Socket 挂入测试容器。未经授权不访问真实 dm。
- 未配置隔离的推理模型，阶段 2 尚缺非脚本化的自动规划、证据分析和回滚建议质量验收。55 项异常矩阵缺口见 TEST_REPORT.md。开发版本仅验证单实例，自主跨进程调度、长期稳定性及生产容量不能据此推断。
- 后续按 IMPLEMENTATION_PLAN.md 顺序继续。阶段 3 的历史压缩与恢复、模型计价、真实引用和缓存仍开放。阶段 4 的受限联网工具、阶段 5 的 MCP、记忆与分支、阶段 6 文件生成、沙箱与主动巡检扩展均未交付。本轮未改已有的手动 GitHub 文件选择、计划作业或其他项目。
