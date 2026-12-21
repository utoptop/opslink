# OpsLink 3.0.0 Web 功能与 API 覆盖审计

## 范围与结论

本次对照 [Axum 总路由](../../src/api/mod.rs)、[个人路由](../../src/api/client_api/mod.rs)、[工具目录](../../src/api/client_api/catalog.rs)、[工作空间路由](../../src/api/workspaces/mod.rs)、[前端工作空间](../../web/src/workspaces)、[个人管理页面](../../web/src/components/ClientAccess.tsx) 和两份 OpenAPI。以下路径均以 `/api/v1` 为前缀。此表是源码和规范的静态核对，不能证明所有分支均通过端到端或生产验证。

**两份规范还没有覆盖全部 HTTP 接口。** 个人协议提供 25 项工具，工作空间规范覆盖 32 项操作。团队服务密钥可调用其中 13 项，仍受角色、资源组、静态主机和具体动作约束。管理员登录、个人凭据生命周期、主机信任、原生终端及大部分 Copilot 管理仍在 Web 侧。

| 路由范围 | 路径模板 | 方法与路径组合 | OpenAPI 覆盖 |
| --- | ---: | ---: | --- |
| `/client/tools/{name}` | 1 | 1 | [个人工具规范](openapi.json) 展开为 25 条具体 POST 路径 |
| 其余 `/client/*` | 10 | 10 | 发现、协议适配、取消和输出分页未列为个人工具 |
| `/clients` 及子路径 | 9 | 13 | 管理端专用，未列入两份规范 |
| `/workspaces` 及子路径 | 25 | 32 | [工作空间规范](workspaces.openapi.json) 逐路径和方法列出，包括规范本身 |
| 其他平台路由 | 141 | 174 | 包括 Web、认证、健康检查、Agent 和 WebSocket 握手，未列入两份规范 |
| 合计 | 186 | 230 | 仅统计显式注册的方法，排除框架隐式 HEAD、静态资源及前端路由 |

比较时应把 25 个工具还原成同一条动态路由。两份规范总共描述 57 个操作，对应 33 种已注册的方法与路径模板组合。剩余 197 种组合包含传输适配、浏览器专用及机器采集接口，不能据此推算业务功能完成率。

## 接入方式与权限

| 身份 | 可用入口 | 限制 |
| --- | --- | --- |
| 个人 Bearer `olk_…` | `POST /client/tools/{name}` 及个人辅助端点 | 受签发人、密钥有效期、工具、动作及主机约束。动态标签仅扩展主机发现及监控。SSH 另需可用的手动解锁或明确的服务授权 |
| 工作空间服务 Bearer `ows_…` | 工作空间规范中声明 `workspaceBearer` 的操作 | 以服务账户权限为上限。不能管理自身凭据、审批变更、调用个人工具或取得交互式终端 |
| Web 会话 `aegis_session` | 工作空间规范中的 `webSession` 操作及按角色开放的 Web 路由 | 工作空间成员资格和平台管理员权限分别检查。个人管理接口使用 [UnlockedAuth](../../src/security/auth.rs)，要求已解锁的平台管理员会话。受限子账户不能进入个人控制台 |
| 独立监控 Agent | `/agent/push` | 使用采集器自身认证。个人或团队 Bearer 不授予上报身份 |

两份规范查询在应用层均不要求业务密钥。启用 [Cloudflare Access 和来源检查](../../src/security/access.rs) 时，外层访问策略仍然适用。个人在线规范要求 HTTPS `server.public_url`，本地文档的 `ops.example.org` 是占位地址。工作空间请求携带 Authorization 时优先检查服务身份，验证失败不回退到 Cookie。

### 个人客户端辅助接口

以下 10 种组合均在 [client_api/mod.rs](../../src/api/client_api/mod.rs) 中注册。除规范查询外都需个人密钥。

| 方法及相对路径 | 用途 |
| --- | --- |
| `GET /client/openapi.json` | 查询工具全集。导入 GPT Actions 时仍需配置个人 Bearer |
| `GET /client/whoami`、`GET /client/tools` | 查看实际身份、授权及可见工具。不能将公开规范的全集当作授权清单 |
| `GET /client/openai`、`GET /client/gemini` | 按授权生成两类客户端的函数声明 |
| `POST /client/openai/call`、`POST /client/gemini/call` | 适配函数调用，复用个人工具执行逻辑，不提供通用模型推理服务 |
| `POST /client/mcp` | [无状态 MCP JSON-RPC](../../src/api/client_api/protocol.rs)，支持版本检查、工具发现及调用，范围限个人工具 |
| `POST /client/requests/{id}/cancel`、`GET /client/requests/{id}/output` | 用当前密钥原始 `request_id` 取消待审批或排队任务，或按字符读取受限 stdout、stderr。不会回滚已发生的副作用 |

### 个人管理 Web 专用路由

注意单数 `/client` 与复数 `/clients` 的区别。以下全部 13 项操作均需已解锁管理员会话。签发人、复验因子、版本和密钥代次规则见 [个人 API 说明](CLIENTS.md)。Bearer 不能借这些路由自我提权。

| 路径 | 方法与用途 |
| --- | --- |
| `/clients` | GET 列出本人签发的密钥和近期请求，POST 签发 |
| `/clients/{id}` | PATCH 编辑、停用、恢复或结束轮换重叠期，DELETE 永久撤销 |
| `/clients/{id}/rotate` | POST 立即轮换或设置有限重叠期 |
| `/clients/{id}/unattended` | GET 查询服务授权，POST 管理静态主机 SSH 授权 |
| `/clients/{id}/turbo` | POST 临时启用或关闭直控 |
| `/clients/requests/{id}` | GET 查询详情，POST 批准或拒绝。此处用管理端内部记录 ID |
| `/clients/requests/{id}/cancel` | POST 取消本人密钥尚未开始的请求 |
| `/clients/calls` | GET 按密钥和游标查看调用记录 |
| `/clients/metrics` | GET 查看个人调用和队列统计，以及进程级 HTTP、SSH 性能指标 |

### 工作空间接口

下表按规范中的安全声明分类，使用 `W = /workspaces`、`S = /workspaces/{id}` 两个缩写。带有多种动作的同一 POST 接口还会检查具体动作。

| 接受的身份 | 操作 |
| --- | --- |
| 公开规范查询，1 项 | GET `W/openapi.json` |
| Web 或服务密钥，10 项读取 | GET `W`、`S`、`S/resources`、`S/stream`、`S/monitor`、`S/events`、`S/versions/{resource}`、`S/plans`、`S/cloud`、`S/cloud/{account}` |
| Web 或服务密钥，3 项提交 | POST `S/plans`、`S/plans/{plan}`、`S/cloud/{account}`。服务身份可在授权内提交计划、取消自己尚可取消的计划或同步被委托账户。通过审批需另一名符合条件的 Web 成员 |
| 仅 Web，团队治理 8 项 | POST `W`、`W/join`、`S/members`、`S/roles`、`S/groups`、`S/services`、`S/keys`、`S/policy` |
| 仅 Web，资源和绑定 4 项 | POST `S/resources`、`S/links`、`S/bindings`、`S/cloud` |
| 仅 Web，工作流与审计 3 项 | GET 和 POST `S/workflows`，GET `S/audit` |
| 仅 Web，故障判断 3 项 | GET 和 POST `S/failover`，DELETE `S/failover/{policy}` |

## 功能对照与缺口

下面列全个人工具名称，工作空间能力按受控路由列示。命令行理论上能执行的操作不计作专用 API 能力。

| 功能 | 个人客户端工具 | 工作空间能力 | Web 专有能力或仍有缺口 |
| --- | --- | --- | --- |
| 登录、团队、账户、角色 | 无 | 团队、邀请、成员、角色、服务账户、服务密钥及权限 | 平台账户创建、口令、登录、SSO、二次验证、恢复与保险库锁定在 `/auth/*`。邀请需已有平台身份 |
| 主机和清单 | `hosts_list` | 资源登记、共享既有主机、组、依赖、版本和增量订阅 | `/hosts` 下 SSH 连接配置、主机测试、信任指纹、断开和删除仍由管理员操作。移除共享不删除主机 |
| 监控、告警和历史 | `fleet_status`、`host_metrics`、`metrics_history`、`incidents_list`、`jobs_list` | 授权资源的缓存监控、近期事件及可见告警 | `/hosts/{id}/metrics/policy`、独立 Agent 及 collector 配置、实时监控 WebSocket 无对应工具。团队 SSE 提供清单增量，不提供连续指标或全量事件。旧版 Web `/hosts/{id}/metrics/history` 保留快照数组，没有统一的分页新鲜度对象 |
| SSH、网络、自动巡检 | `server_diagnose`、`network_probe`、`server_exec` | 经绑定、审批的固定只读诊断，可按周期或新告警提交待审计划 | 团队没有任意 Shell 入口。个人网络探测限获准主机。平台巡检、维护及运行手册在 `/ops/*`，未统一到团队工作流 |
| 交互终端 | `terminal_list`、`terminal_tail`、`terminal_send` | 可登记终端资源 | 共享、控制开关和新建交互 PTY 使用 `/terminals/*` 及 `/ws/terminal/{host_id}`。个人工具仅操作签发人已共享的标签，发送还需开启控制 |
| SFTP | `file_list`、`file_read` | 无文件操作 | 列目录和读文本仍按高敏感任务授权。写入、下载、上传、改权限、重命名、删除及跨机传输在 SFTP Web 路由 |
| Docker 与 Compose | `containers_list`、`container_action`、`compose_list`、`compose_action` | 资源登记及期望配置 | 个人支持指定容器启停重启和已有 Compose 项目的受限操作。容器 inspect 和跟随日志 WebSocket 无对应工具。团队登记容器不授予 Docker 控制权 |
| 项目、数据库和部署 | `projects_list`、`releases_list`、`postgres_action`、`service_preview`、`service_deploy` | 项目及环境分组、资源版本、期望值和回滚计划 | 个人部署限已保存服务与固定提交，数据库限检查、启停和备份。GitHub 连接、部署凭据、创建服务与数据库仍走 `/projects/*`。团队期望值和回滚只更新本地版本记录 |
| 任务与审批 | `request_status`、`request_wait` | 按版本提交、审批、取消、查询影响范围及执行结果 | 个人任务审批走 `/clients/requests/*`。Copilot 提案、平台复核与团队计划有各自授权和状态，尚无跨系统统一审批入口。HTTP 成功不能代替完成验证 |
| 云、同步与故障判断 | 无云账户工具 | 四类云连接器，可在授权范围内读取、同步清单和管理本地连接。支持双栈 DNS 判断策略 | [云适配器](CLOUD.md) 按服务商提供有限只读能力。[故障判断](FAILOVER.md) 提供建议，不自动切流。未开放云主机启停、云资源增删、DNS 写入或付费动作。未见工作空间网页的故障判断配置入口 |
| 审计和事件 | 仅上列受限任务和告警查询 | 工作空间审计搜索、分页、导出与事件查询 | 工作空间审计需具备权限且未限制到部分资源组的 Web 身份。个人密钥无全局审计权。平台审计在 `/audit`。没有面向服务密钥的跨团队日志导出 |
| Copilot 及管理偏好 | 无 | 无模型管理 | `/ai/*` 的模型路由、供应商、对话、图像、审批、费用、MCP 服务器配置，以及 `/snippets` 不属于这两套外部操作协议 |

## 后续验收重点

1. 优先为 10 个个人辅助端点和 13 个个人管理操作补齐独立的 OpenAPI 契约与反向权限测试。管理路由应继续要求独立的管理员身份，避免把管理员操作直接导入 AI 工具目录。
2. 按认证、主机、项目、Copilot、采集和 WebSocket 分组补齐平台接口文档。区分会话、Agent 和回调身份，单独描述流式消息、错误与重连。保留旧数组返回格式，新增统一元数据时采用版本化响应。
3. 需要团队实际部署或云端写入时，先建立目标级执行授权、权限撤销复验、业务结果验证和审计回滚。当前无法用期望值更新、DNS 建议或资源登记替代真实执行。

复核工作空间路由与规范可运行 `python3 scripts/workspace_schema.py --check`。个人协议兼容测试见 [client29_smoke.py](../../scripts/client29_smoke.py)，生命周期和权限测试见 [client30_smoke.py](../../scripts/client30_smoke.py)。本审计只读取现有源码和文档，未启动服务或访问外部系统。
