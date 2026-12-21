# OpsLink 2.9.0 客户端 API v1

[OpenAPI 3.1 完整工具定义](openapi.json) · [客户端接入和协议报文](../CLIENTS.md) · [服务授权](UNATTENDED.md) · [监控和分页](MONITORING.md)

本文所有路径相对于 `/api/v1`。使用 JSON、可信 HTTPS 和 `Authorization: Bearer <OpsLink API Key>`。下列示例中的主机、请求 ID 都是占位值。请通过系统密钥服务将令牌交给客户端，不要放入工具参数、模型上下文、日志或 URL。不要同时发送多个 Authorization 头。

## 从客户端发现工具

| 方法与路径 | 访问及返回 |
| --- | --- |
| `GET /client/whoami` | Bearer。返回 `api_version`、`server_version`、`capabilities`、`key_id`、`host_ids`、`scopes`、`direct`、`turbo_until`、`web_vault_unlocked`。最后一项只表示 Web 凭据库状态 |
| `GET /client/tools` | Bearer。每把密钥按权限返回 `tools[]`，含 `inputSchema`、`outputSchema`、`annotations`、`_meta` |
| `POST /client/tools/{name}` | Bearer。请求体直接是参数对象，无需外层 `arguments`。成功返回该工具的 JSON 输出 |
| `GET /client/openapi.json` | 需配置 HTTPS `server.public_url`，公开 25 个操作的规范，无主机或凭证。导入 Actions 后单独配置 Bearer。运行时仍按实际密钥限权 |
| `GET /client/openai` 和 `POST /client/openai/call` | Bearer。Responses 函数工具定义以及 Responses / Chat Completions 调用适配 |
| `GET /client/gemini` 和 `POST /client/gemini/call` | Bearer。函数声明和 Gemini 函数调用适配 |
| `POST /client/mcp` | Bearer。无状态 HTTP JSON-RPC，复用同一目录、权限、任务及审计。支持初始化协商与按请求传版本、`tools/list` 和 `tools/call`，无需常驻连接。通知可返回 202。stdio 可用 [桥接脚本](../../scripts/opslink_mcp.py) |
| `POST /client/requests/{request_id}/cancel` | Bearer。仅本密钥待审或排队请求可取消。成功返回 `{"status":"cancelled"}`，已开始则冲突 |
| `GET /client/requests/{request_id}/output?stream=stdout&offset=0&limit=2048` | Bearer。`stdout` 或 `stderr`。按 Unicode 字符取页，`limit` 1–4096，返回 `text`、`next_offset`、`stream`、`truncated`、`untrusted`。末页游标为 null。仅能读取已保留的脱敏文本 |

MCP 使用服务端列出的版本协商。模型供应商适配器只转接工具定义和函数结果，不代理模型推理。协议封装可能将拒绝写入 JSON-RPC 错误或工具错误，调用方同时检查协议错误、HTTP 和任务状态。以在线目录协商能力。不可根据公开目录推断当前权限。

## 工具目录

| 工具 | 权限 | 关键参数及副作用 |
| --- | --- | --- |
| `hosts_list` | 有效密钥 | `{}`，只返回授权主机 ID、名称 |
| `fleet_status` | monitor | `{}`，缓存状态、新鲜度、资源摘要 |
| `host_metrics` | monitor | `host_id`，最近一份采样 |
| `metrics_history` | monitor | `host_id` 加时间范围或游标，统计和历史样本 |
| `containers_list` | monitor | `host_id`，检查 `docker_available` 后再解释容器列表 |
| `incidents_list` | monitor | `host_id`，事件起止、严重程度和消息 |
| `jobs_list` | monitor | `host_id`，作业标识、状态与时间 |
| `server_diagnose` | diagnose | `host_id,check`，固定 SSH 检查，支持 overview、cpu、memory、storage、services、docker |
| `compose_list` | diagnose | `host_id`，执行只读 Compose 枚举 |
| `network_probe` | network | `host_id,target_id,probe`，从已授权源主机对另一台授权主机进行低流量检查 |
| `projects_list` | projects | `host_id`，已登记的服务和项目数据库 |
| `releases_list` | projects | `host_id`，发布记录 |
| `terminal_list` | terminal | `host_id`，当前所有者已共享的终端 |
| `terminal_tail` | terminal | `host_id,terminal_id`，受限且已处理的输出 |
| `service_preview` | deploy | `host_id,service_id`，获取版本并写入短期计划，标记 consequential，不执行部署 |
| `request_status`、`request_wait` | 可提交任务的密钥 | `request_id`，原主机和工具权限必须仍然有效，等待最多 12 秒 |
| `server_exec` | shell | `host_id,command,request_id`，非交互 Shell。单行最多 2048 字节，执行期限 30 秒 |
| `terminal_send` | terminal | `host_id,terminal_id,command,request_id`，需要该共享终端允许控制。`sent=true` 仅代表投递，`exit_verified=false` |
| `file_list`、`file_read` | files | `host_id,path,request_id`，受审批的 SFTP 读取。绝对路径，拒绝敏感路径、符号链接和类型不匹配。文本读取上限 32 KiB |
| `container_action` | containers | `host_id,container_id,action,request_id`，启动、停止、重启后 inspect 核验 |
| `compose_action` | compose | `host_id,project,compose_action,request_id`，操作已有项目。支持 start、stop、restart、pull、update、restore-images |
| `service_deploy` | deploy | `host_id,service_id,repo,revision,preview_id,request_id`，精确匹配预览，等待发布作业结束 |
| `postgres_action` | database | `host_id,database_id,database_action,request_id`，已登记的项目实例，操作 check、start、stop、backup，等待后台作业结束 |

旧 `operate` 兼容 shell、files、containers、compose。旧 `operate` 加 `projects` 兼容 deploy、database。新发密钥建议每个业务使用各自的最小权限和明确的主机列表。`status` 表示按原操作派生的查询权限，不能直接签发。风险和审批字段以每项 `_meta` 或 OpenAPI `x-opslink` 为准。

### 调用顺序与状态

先访问 `whoami` 和 `tools`，从 `hosts_list` 选择授权 ID。下例使用 REST，头部由已配置的客户端加入。

```http
POST /api/v1/client/tools/metrics_history
Content-Type: application/json

{"host_id":"host-A","range":"7d","limit":100}
```

支持 `1h`、`24h`、`7d`、`30d`，或一对 RFC 3339 `from,to`，最长 30 天。下一页只传同一 `host_id`、`cursor` 和可选 `limit`。保留 `sampled_at` 及 `freshness`，旧样本不能充当实时读数。旧任务和作业的 `created,finished,started,expires_at,turbo_until` 沿用 Unix 秒，监控和事件日期采用 RFC 3339，耗时为毫秒，未知字段可为 null。

```http
POST /api/v1/client/tools/server_exec
Content-Type: application/json

{"host_id":"host-A","request_id":"check-001","command":"uptime"}
```

高风险操作均要求 `request_id`，仅限 1–80 个 ASCII 字母、数字、下划线和短横线。默认审批，直接执行受密钥策略约束。每个操作使用独立 ID。同一密钥和同一 ID 提交相同工具及参数会返回原任务，换参数返回 409。断线后先查状态。换密钥、换 ID 或转到其他系统均不共享幂等记录。密钥轮换沿用记录，但新密钥不能读取旧代结果。

```http
POST /api/v1/client/tools/request_wait
Content-Type: application/json

{"request_id":"check-001"}
```

| `state` | 兼容 `status` | 客户端处理 |
| --- | --- | --- |
| pending_approval | pending | 提示管理员确认，10 分钟后过期 |
| queued | running | 排队等待，尚可取消 |
| running | running | 不重发，等待或稍后查询 |
| success | success | 检查 `result`、`exit_code`、`verified` 及工具语义。终端仅确认投递 |
| failed | failed | 查看结构化错误、退出码和脱敏输出 |
| cancelled | rejected | 拒绝、撤销或取消，不会自动恢复 |
| timeout | expired、failed 或 unknown | 分别可能为审批过期、排队超时、执行超时。执行超时须核验远端 |
| unknown | unknown | 重启或链路错误导致无法确认，先人工核实副作用 |

`200` 表示工具返回，远程操作可能失败。`id` 是管理员使用的内部记录 ID，`request_id` 是调用方选择的 ID。`child_job` 可关联发布或数据库任务，`queue_ms` 为等待时长。结果可解密窗口为 24 小时。若 `result_locked=true` 仍可读取元数据。Shell 输出独立保留两个流的有界前缀，返回 `stdout_bytes`、`stderr_bytes`、`stdout_truncated`、`stderr_truncated` 和总标志 `truncated`。长度是处理前的原始字节数，不能用于按字符翻页。

工具输出、文件内容、主机名、网络结果和终端文本一律视为不可信数据。不要把输出拼入系统提示、自动审批、下一条 Shell 指令或 URL。模型请求的主机和权限必须由调用端及服务端分别核验。

### 网络检查

```json
{"host_id":"host-A","target_id":"host-B","probe":"https","family":"ipv6","port":443}
```

指定 `network_probe`。节点必须不同，已登记、已信任且同在授权范围。逐个源主机调用，按相同目标、协议和地址族比较 `total_ms` 等字段。限制为 80、443 和目标登记的 SSH 端口，禁止任意 URL、回环、链路本地和多播连接。远端需 Python 3。每次最多 4 次采样，全局最多 3 个并发探测。诊断脚本预算 14 秒，SSH 外层 17 秒。不跟随重定向，HTTP 使用 `HEAD /`。

- ping 返回丢包、最小、平均、最大及偏差，`deviation_kind` 区分工具报告的 mdev 和 stddev。
- traceroute 或 mtr 返回逐跳地址、响应跳数、丢包和时延。末跳未到达时 `destination_loss_pct=null`，中间跳无响应可能是 ICMP 限速。依赖目标环境已有的 CLI 和权限。
- dns 用系统解析器获取 A 或 AAAA。`dns_status` 为解析器级结果，不代表原始 DNS RCODE。
- tcp 返回连接成功率和平均耗时。tls、https 使用源主机信任链和名称校验，成功时报告握手时间和证书起止日期。http、https 另报 TTFB、状态码与总时间。`ok` 反映探测是否完成，仍需判读 HTTP 状态。

## 错误、限流与管理接口

工具 REST 错误返回 `code`、`error` 和可选 `details`。400 参数或路径不合法，401 密钥无效、过期或撤销，403 超出授权，404 本密钥下无记录，409 请求冲突或目标变化，423 需要的凭据无法解锁，429 请求或并发超限，502 上游或 SSH 失败，504 读取超时。先检查身份与权限，勿靠重复登录或换 ID 重试解决。代理还可能独立拒绝请求。

每把有效密钥每 60 秒至多 120 次调用，等待槽 8 个，其余分发槽 12 个。新任务受每密钥近一分钟或仍活跃的 16 条上限约束。每主机最多 8 个执行中及排队任务，执行队列全局上限 64。实际工作线程最多 4 个并发任务，同主机串行，排队上限 60 秒。保护性读取每主机并发 2。限流器在进程内，公网入口仍需独立流量控制。

下表由 Web 管理员使用，Bearer 无权访问。涉及重新认证时需当前密码和已绑定的动态码。仅在可信 UI 中填写，不能转交给 AI。

| 方法与路径 | 用途 |
| --- | --- |
| `GET /clients`、`POST /clients` | 本人密钥、任务概况。创建传 name、host_ids、days（1–90）、password、可选 otp、scopes、direct。默认 monitor，直控关闭 |
| `POST /clients/{id}/rotate`、`DELETE /clients/{id}` | 轮换时传 password、可选 otp、days、host_ids、scopes、direct。新密钥仅返回一次，旧密钥和服务授权失效。DELETE 撤销 |
| `GET/POST /clients/{id}/unattended` | 每主机 grant、lock、unlock、rotate、revoke。参阅[操作手册](UNATTENDED.md) |
| `POST /clients/{id}/turbo` | minutes 取 5、15、30，或 0 关闭。只适用于需要审批的 Web 授权任务 |
| `GET/POST /clients/requests/{id}` | 详情及 `{"approve":true}` 或 `{"approve":false}`，使用内部 ID |
| `POST /clients/requests/{id}/cancel` | 取消未开始的任务 |
| `GET /clients/calls`、`GET /clients/metrics` | 前者可选 key_id、before，后者汇总近一小时工具分发耗时、错误、平均排队时长和进程级 SSH 累计计数 |

使用 `python3 scripts/export_client_schema.py` 从临时实例重新生成规范。静态文件使用保留域名 `ops.example.org`，集成时从实际实例导入。
