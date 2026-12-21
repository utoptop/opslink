# OpsLink 3.0.1 · AI Copilot

**[3.0.1 升级与回退](docs/3.0.1/RELEASE.md)** · SQLite / PostgreSQL 19 · schema v23 · Linux AMD64 / ARM64

[客户端 API](docs/3.0.1/openapi.json) · [工作空间 API](docs/3.0.1/workspaces.openapi.json) · [多云资源与审批](docs/3.0.1/CLOUD.md)

在「账号与安全 → API 与客户端」中，管理员可批量授予仅采集权限，或按密钥分开设置 SSH 执行和独立读取结果。升级不会自动新增权限。需要网络诊断时单独启用 network_probe。

### 3.0.0 基线与兼容说明

[审计与变更范围](docs/3.0.0/AUDIT.md) · [权限与客户端](docs/3.0.0/CLIENTS.md) · [工作空间 API](docs/3.0.0/WORKSPACES.md) · [界面](docs/3.0.0/UI.md) · [多云](docs/3.0.0/CLOUD.md) · [DNS 研判](docs/3.0.0/FAILOVER.md) · [监控](docs/3.0.0/MONITOR.md) · [验收与性能](docs/3.0.0/TESTS.md) · [升级和回退](docs/3.0.0/UPGRADE.md) · [限制](docs/3.0.0/LIMITS.md)

首次升级保留个人控制端与旧 API。新团队在「工作空间」中创建。把只需团队权限的成员设为受限子账号，再按项目组邀请。云同步为只读，诊断需要绑定已有 SSH 委派并通过独立审批。配置版本记录不会直接变更远端部署。

[Web 与 API 覆盖审计](docs/3.0.0/COVERAGE.md) · [个人客户端 OpenAPI](docs/3.0.0/openapi.json) · [工作空间 OpenAPI](docs/3.0.0/workspaces.openapi.json)

### 既有个人控制端

[2.9 交付与测试](docs/2.9.0/TESTS.md) · [审计与边界](docs/2.9.0/AUDIT.md) · [API v1](docs/2.9.0/API.md) · [无人值守 SSH](docs/2.9.0/UNATTENDED.md) · [监控与历史](docs/2.9.0/MONITORING.md) · [升级和回退](docs/2.9.0/UPGRADE.md)

进入「账号与安全 → API 与客户端」管理访问密钥，按主机和工具授权。默认只读监控。无人值守需要部署者提供外部服务密钥，管理员逐主机确认指纹并授权。只需持续监测时优先使用独立 Agent。

[权限分配](docs/screenshots/2.9.0/client-scopes.png) · [已授权主机](docs/screenshots/2.9.0/granted.png) · [移动端锁定](docs/screenshots/2.9.0/mobile-locked.png) · [单机策略](docs/screenshots/2.9.0/policy.png) · [历史统计](docs/screenshots/2.9.0/history.png) · [过期提示](docs/screenshots/2.9.0/stale-host.png)

[开发进度](DEVELOPMENT_PROGRESS.md) · [审计](ARCHITECTURE.md) · [升级与回退](UPGRADE.md) · [实测](TEST_REPORT.md) · [计划](IMPLEMENTATION_PLAN.md) · [任务 API](COPILOT_API.md)

新任务生成审批后暂停。确认主机、命令与回滚方案后再批准，高风险操作需要二次确认。关闭浏览器不会取消任务。执行结果未知时请先人工核对，禁止直接重发。默认手动模式下，依赖加密凭据的任务在重启后需管理员解锁。外部 AI 客户端可单独启用按主机授权的无人值守 SSH。已部署独立 Agent 的主机自动恢复监控，无需登录。请先阅读升级说明，在隔离副本中验收。

[0.9.4 Nexus AI 与 GPT 工具调用](UPGRADE-0.9.4.md) · [0.9.3 Gemini 工具回传](UPGRADE-0.9.3.md) · [0.9.2 Nexus AI 令牌与模型读取](UPGRADE-0.9.2.md) · [0.9.1 接入 Nexus AI 与容器趋势浮窗](UPGRADE-0.9.1.md) · [登录与恢复、采集器和 AI 任务](UPGRADE-0.9.md) · [服务配置](opslink.toml.example) · [Agent 服务示例](deploy/opslink-agent.service)

新装使用管理员 ID 和账号密码。升级旧库时仅管理员首次登录需要原凭据库主密码。完成迁移后请进入「账号与安全 → 登录与恢复 → 管理员恢复码」，验证身份并离线保管恢复码。请勿在聊天、工单或命令行参数中传递密码或恢复码。

自托管 SSH 运维工作台。Rust / Axum 服务内嵌 React 前端，默认使用 SQLite 存储主机、会话、审计和监控历史。已有安装继续使用 `aegis-ssh` 二进制、专用配置文件 `opslink.toml` 和 `/data/aegis.db`。

## 监控首页

多机总览按服务器逐行显示 CPU、内存和磁盘的液位百分比，以及负载、网络收发、容器与更新状态。点击列名排序，点击主机行查看详情。容器用量图仅请求当前选中主机的历史数据。支持主机、地址或标签搜索。

[桌面总览](docs/screenshots/2.8.1/monitor-home.png) · [三台主机](docs/screenshots/2.8.1/fleet-three.png) · [手机总览](docs/screenshots/2.8.1/mobile-monitor-home.png)

### 独立监控 Agent

管理员进入「监控 → 多机总览 → 部署 Agent」，勾选已核验 SSH 指纹的 Linux 服务器，点击「一键部署」。首次收到有效采样后即接管监控。锁库、退出和控制端重启均不需要人工重新解锁。部署前请核对站点 HTTPS 地址、目标机系统与 Docker 组权限。

[部署条件与排障](docs/MONITOR_AGENT.md) · [部署窗口](docs/screenshots/2.8.1/agent-install.png) · [上报状态](docs/screenshots/2.8.1/agent-live.png)

多机总览和单机详情都可切换实时、15 分钟、1 小时、6 小时、24 小时、7 天、14 天和 30 天。进入「Docker 内存使用」，切换内存或 CPU，按名称或 ID 筛选。点击「排行」可单看一个容器。悬停查看逐项用量和总计，点击或轻触固定，方向键切换时间，Esc 关闭。

[内存堆叠图](docs/screenshots/2.7.0/docker-memory.png) · [30 天趋势](docs/screenshots/2.7.0/docker-month.png) · [手机效果](docs/screenshots/2.7.0/docker-mobile.png) · [53 个容器](docs/screenshots/2.7.0/tooltip-53.png)

高频记录默认保留 24 小时，独立的 30 天归档按主机每半小时保留一条真实快照。升级时自动回填仍可读取的数据。时间轴按可用样本展开，丢失的历史无法补采。卡片上的采样峰值是图中各时间点合计的最大值，短时峰值可能落在采样点之间。

## 外部 AI 客户端

管理员在「账号与安全 → API 与客户端」创建独立密钥，选择主机、有效期、工具权限和执行方式。默认仅读取授权范围内的监控数据。外部接口支持 GPT Actions、OpenAI Responses 和 Chat Completions 函数工具、Gemini 函数工具、Gemini CLI 和 Antigravity 的 MCP 连接。详见[接入和权限表](docs/CLIENTS.md)。

- [接入配置和测试](docs/screenshots/2.6.0/clients.png) · [调用记录](docs/screenshots/2.6.0/client-calls.png) · [Turbo](docs/screenshots/2.6.0/client-turbo.png) · [真实 CLI 回归](docs/CLIENT_CLI_SMOKE.md)
- 在「接入配置」选择客户端并复制模板。监测可直读。写入默认逐次审批。按密钥开启 Turbo 可在指定主机上临时免审批，锁定凭据库、重启或到期后自动恢复。
- 工具使用 `/api/v1/client`。仅使用独立 Bearer 密钥。工具端点无法登录管理员账号、签发密钥或批准自身请求。
- Google OIDC 和 GitHub 登录可在验证身份后直接解锁。开启动态码时，外部授权后仅输入验证码。2.4 及之前的管理员旧绑定须先在有效的解锁会话内迁移一次。见[登录与恢复](docs/AUTHENTICATION.md)。

## 项目与部署

[项目与密钥](docs/PROJECTS.md) 按项目、环境、服务组织发布。以 [Dokploy](https://github.com/dokploy/dokploy) 的项目层级和 [GitHub App 连接方式](https://docs.dokploy.com/docs/core/github) 为参考，保留 OpsLink 的 SSH 指纹检查、固定提交和操作确认。

- 登录只验证用户身份。进入「项目与密钥 → Git 来源」创建独立 GitHub App，并在 GitHub 安装、授权需要访问的仓库。返回后关联安装实例，选择仓库和分支。旧授权可在密钥库管理。
- [在项目里部署 PostgreSQL 19](docs/POSTGRES_SERVICE.md) 支持隔离网络、持久卷、状态检查、启停和备份。
- [将 PostgreSQL 19 作为 OpsLink 主存储](docs/POSTGRES_PRIMARY.md) 是可选功能。SQLite 升级到 v22 可以沿用原专用配置。

## 本地隔离试用

新版 Docker 容器从 `/etc/opslink/opslink.toml` 读取配置。已有实例先按 [迁移步骤](UPGRADE.md) 导出旧配置、备份并更新 Compose。新装时先在独立目录准备文件，避免覆盖已有设置。请在独立的测试 Docker 环境运行，避免服务名、数据目录和端口冲突。

```sh
cp -n opslink.toml.example opslink.toml
chmod 600 opslink.toml
```

按需编辑文件。Linux Docker 绑定挂载时，确保容器 UID 65532 能读取配置和写入数据目录。下列命令适用于标准 Linux ARM64 Docker 测试机，先构建或加载本地镜像。上线流程请用[生产升级说明](docs/3.0.0/UPGRADE.md)。

```sh
sudo chown 65532:65532 opslink.toml
sudo install -d -m 0700 -o 65532 -g 65532 data
docker compose -f docker-compose.yml -f deploy/compose.local.yml run --rm --no-deps aegis-ssh --config /etc/opslink/opslink.toml --check-config
docker compose -f docker-compose.yml -f deploy/compose.local.yml up --no-build --wait -d
```

- [配置模板](opslink.toml.example) 覆盖服务、会话、Google、GitHub、Cloudflare、监控、通知、巡检和 Agent。配置以只读方式挂载，编辑后使用同一组 Compose 文件强制重建容器。不要把实际配置提交或打包到镜像。
- 终端顶部的「＋」打开服务器选择器。按名称、标签、地址或用户名搜索，按 Enter 在所在分屏新开终端。Esc 取消。页面右上角可开启或退出浏览器全屏。
- Copilot 的工具菜单集中管理知识库、素材和对话设置。GitHub 授权与仓库选择位于「项目与密钥」。已保存的历史附件链接仍可使用。
- [新版界面与测试](TEST_REPORT.md) 提供桌面、移动端和登录页面示例。

## 登录、监控与项目

- [登录与双重验证](docs/AUTHENTICATION.md) 介绍部署配置、回调地址、验证器和短时登录。管理员进入「账号与安全 → 登录与恢复 → 登录方式」，可扫码绑定、更换或解绑验证器，以及关联已配置的 Google 和 GitHub 账号。
- 监控总览支持搜索主机、筛选异常和按资源排序。单机视图可跳转到资源、容器和告警。断线期间保留最后采样并标出状态，收到新数据后再恢复容器操作。
- [项目与密钥](docs/PROJECTS.md) 支持存储、验证及轮换 GitHub 与 Cloudflare 令牌。从主机、Compose 或项目入口预览 GitHub 提交，确认目标后拉取代码或执行 Compose 部署。只部署已审查的可信代码。
- [界面预览和本次验收](TEST_REPORT.md) 使用隔离测试数据。

## Copilot 与主动维护

3.0.0 双架构镜像已发布，数据库结构版本为 v22。[升级前检查与回滚](docs/3.0.0/UPGRADE.md)

- 在 Copilot 输入区点「生成图片」，选画幅并描述图片。也可以输入 `/image`、`/画图` 或 `/生图` 加描述。显式生图仅发送本轮文字，结果随会话保存，可放大下载。需要提供方支持图片生成。未发现合适模型时，先到「AI 管理中心 → 模型服务」同步模型，按需检查「高级设置」中的路由。
- 终端选中文字或输入命令后可直接提问。也可提取最近 20 或 50 行，检查脱敏预览后再发送。脱敏仅覆盖常见格式，建议人工复查。代码块「填入」将单行建议放进命令栏，回车才执行。实时共享和接管分别授权，接管后 AI 可以直接发送终端输入。
- 在「运维中心 → 主动维护」选择本地规则或 AI 分析。默认关闭。后台仅做只读巡检，按告警持续时间和数据新鲜度触发，同一事件在同一级别只处理一次。确认恢复后记录。冷却时间默认为 30 分钟，每个 UTC 日默认最多 8 批。锁库且没有独立巡检凭据时会退回本地规则。AI 分析可能发生模型费用。
- 主导航按工作区、运维、设置分组。`Alt+B` 隐藏或显示侧栏，`⌘/Ctrl+J` 快速切换。AI 管理中心的三个入口是模型服务、用量和高级设置。

选定授权主机后，任务面板展示轮次、证据、预算与审批进度。审批卡片可展开查看主机和任务 ID、有效期与操作摘要。配置写入、重载与回滚分别审批。未知结果需要人工核实。增强诊断、HAProxy Runtime、单行配置变更和受控重载均须按 [隔离升级步骤](UPGRADE.md) 配置。未通过的功能和复测边界列在 [测试记录](TEST_REPORT.md)。

## 从主机到诊断

1. 在主机库添加 SSH 主机。标签自动生成分组，星标用于置顶。按 ⌘K 或 Ctrl+K 搜索地址、用户名、端口和标签。点击主机名切换到已开终端，点击「终端」另开会话。
2. 在「监控」看集群总览，或点击主机行进入单机详情。图表可悬停查看数值，也可按方向键浏览。Docker 面板可在内存和 CPU 趋势间切换。
3. 点击「采集告警」查看当前告警与已恢复事件。「AI 排查」会为对应主机创建一份可编辑草稿，点击发送才会请求模型。`get_metric_history` 在选中范围内查询近 5 分钟至 30 天的历史统计。超过 24 小时使用小时汇总，内存峰值不可用。
4. 在「AI 助手 → 模型设置」选择 Nexus AI、Gemini 或 OpenAI 兼容服务。新建普通会话默认「仅对话」，也可以选择单机、多机或全部主机。已保存会话会恢复原有主机范围。模型可以调用选定主机上的只读工具，变更通过提案、人工审批和审计执行。请检查命令、目标、风险与回滚方案。

## Nexus AI 与用量

在「AI 助手 → 模型设置 → 接入 Nexus AI」填写应用令牌和从 OpsLink 服务端可访问的地址。主机网络模式可用 `http://127.0.0.1:8787/v1`，独立网络容器应使用网关服务地址。读取授权模型后检查模型能力、协议和价格。仅支持统一接口的旧令牌可继续使用。

- 模型清单需要 `models`。原生协议还需要 `native` 和相应端点权限。OpenAI 使用 `chat` 或 `responses`，DeepSeek 使用 `chat`，Gemini 使用 `generate`，Anthropic 使用 `messages`。权限会随应用令牌和模型配置变化。
- 「用量与能力」区分当前应用令牌的网关额度和当前用户在 OpsLink 的对话消耗。查询额度需要 `usage`，获取单请求回执还需要 `extension`。未设置上限显示“不限”，无数据用破折号表示。用量明细列出首 Token 时间、请求协议、缓存、上下文占比及费用来源。费用按美元估算。
- 引用只关联当前消息中已记录的工具结果。可展开核查来源、时间、失败原因、脱敏内容与哈希。标为“部分完成”的任务仍有未验证项。
- 容器内 HAProxy 的精确授权、采样口径、独立审批和回退步骤见 [升级与回滚](UPGRADE.md)。

## 文件与图表

- 点击附件、拖放文件或粘贴截图。每轮最多 6 件、合计 2 MiB，UTF-8 文本合计不超过 128 KiB。支持源码、日志、配置、PNG、JPEG、WebP、GIF 和 PDF，实际图片与 PDF 理解能力取决于模型及网关。使用反向代理时应允许至少 4 MiB 的请求体和 SSE 流式响应。
- 文本附件在服务器上按规则脱敏。图片与 PDF 原样发送，规则也无法识别所有敏感文本。发送前请检查文件、文件名和提示词。附件内容加密保存，文件名、普通对话文本和工具摘要以明文存储于 SQLite，请保护数据目录和备份。删除会话会级联删除对应附件记录。文件仅随附加的那一轮发送，后续可点文件旁的加号重新附加。浏览器按长度选择最近最多 40 条消息，并在剩余空间中补充原始目标与明确决定。服务端压缩发送给模型的历史副本。原始会话保留。
- 回复支持 Markdown 表格、任务列表、数学公式、代码高亮、复制、代码下载和图片放大。外链仅允许 HTTPS 图片，并在点击后加载。可要求模型输出 `mermaid` 围栏代码绘制架构、流程、时序或实体关系图，图表可切换为源码。语法错误时保留代码。可显示兼容服务返回的内嵌图片，未启用额外的付费生图工具。

## 监控与数据

已部署独立 Agent 的主机重启 OpsLink 后自动恢复上报。使用普通 SSH 采集且未设置独立采集密钥的主机仍需要管理员首次解锁。Linux 上通过 `/proc`、`/sys`、`df`、`ss` 或 `netstat` 读取指标，容器信息需要目标用户拥有 Docker 读取权限。硬件不提供传感器、缺少磁盘计数器或采样基线时显示空值。磁盘吞吐由常见整盘设备的扇区增量计算，不重复累加分区和逻辑映射设备。网络为非回环接口之和，桥接或隧道可能重复计算流量。

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `monitor.background_secs` | 20 | 后台持久化采样周期，秒 |
| `monitor.websocket_secs` | 2 | 打开单机实时监控时的轮询间隔，秒 |
| `monitor.retention_hours` | 24 | 高频记录与已恢复告警的保留小时数。30 天趋势另行归档 |
| `auth.vault_idle_secs` | 1800 | 加密库空闲超时，秒 |
| `auth.secure_cookie` | false | 通过 HTTPS 提供服务时应设为 true |

独立监控 Agent 在 Web 锁库后继续工作。支持为直连主机安装受限采集公钥用于断线和重启后重连。锁定时可查看只读摘要。CPU、内存和磁盘的默认预警线分别为 80%、82%、85%，可在运维中心调整。支持外部告警、恢复通知与聚合趋势。

## 构建与回归

```sh
(cd web && npm ci && npm run build)
cargo build --locked
cargo test --locked
(cd web && npm run test:ui)
```

浏览器测试默认使用 Chrome 和本地调试二进制，启动临时数据库与模拟模型，使用模拟 GitHub 和集群响应。指定 `PW_CHANNEL` 可切换 Playwright 浏览器通道。生产构建使用 Dockerfile 内的 Linux 工具链。

```sh
docker buildx build --load --platform linux/arm64 --build-arg VCS_REF="$(python3 scripts/build_identity.py)" -t opslink-test:3.0.0 .
```

请按[构建、镜像摘要、备份与恢复](docs/3.0.0/UPGRADE.md)验证来源及升级条件。生产变更和推送需要单独授权。

界面与监控设计参考 [Termius](https://termius.com/) 和 [Beszel](https://github.com/henrygd/beszel)。GitHub 接入使用 [GitHub REST API](https://docs.github.com/en/rest/repos/repos)。
