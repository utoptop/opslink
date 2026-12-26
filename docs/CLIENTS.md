# 从 AI 客户端连接 OpsLink

2.9.0 的 [25 种工具和任务状态](2.9.0/API.md)、[OpenAPI](2.9.0/openapi.json)和[服务模式](2.9.0/UNATTENDED.md)提供完整契约和权限说明。

OpsLink 提供运维工具。模型和推理账号由客户端选择。这里的 API 密钥用于访问 OpsLink，模型供应商的密钥仍由各自的 SDK 管理。接入时请选择 MCP、GPT Actions 或函数调用，保持现有模型的推理地址不变。

| 使用场景 | 接入方式 | OpsLink 入口 |
|---|---|---|
| 自定义 GPT | OpenAPI 3.1 + Bearer | `/api/v1/client/openapi.json` |
| Gemini CLI、Antigravity 和支持远程 MCP 的工具 | Streamable HTTP | `/api/v1/client/mcp` |
| 仅支持 stdio 的本地客户端 | [Python 适配器](../scripts/opslink_mcp.py) | `/api/v1/client/mcp` |
| OpenAI Responses API | 远程 MCP 或函数定义 | `/api/v1/client/mcp`、`/api/v1/client/openai` |
| Gemini API generateContent | 函数定义 | `/api/v1/client/gemini` |
| 自建应用 | REST | `/api/v1/client/tools`、`/api/v1/client/tools/{name}` |

## 从页面一键接入

1. 在「账号与安全 → API 与客户端 → 接入配置」选择密钥和客户端。可生成 Gemini CLI、Antigravity、GPT Actions、Codex、通用 MCP、OpenAI、Gemini 和 REST 配置。
2. 默认复制占位模板。刚签发或临时粘贴有效密钥后，支持明文认证字段的模板可勾选「本次复制包含密钥」。页面约两分钟后清除临时输入，系统剪贴板和已保存的个人配置需自行保护。系统无法从密钥摘要恢复旧密钥。
3. GPT Actions 用「复制导入链接」，再单独配置 Bearer。Codex 复制 TOML 配置并从 `OPSLINK_API_KEY` 环境变量读取凭据。参见 [Codex MCP](https://developers.openai.com/codex/mcp/) 和 [GPT Actions 认证](https://developers.openai.com/api/docs/actions/authentication/)。
4. 「测试连接」只向当前站点发请求。没有密钥时仅测试访问和匿名拒绝。提供密钥后会核对身份、可用工具和主机列表，并按所选协议调用只读工具。MCP 与站点公开地址不匹配时，只做当前站点的 REST 验证并显示提示。网页检测不包含第三方网络和账号测试。[真实客户端验收](CLIENT_CLI_SMOKE.md)另有记录。

## 先验证最小权限连接

1. 在「账号与安全 → API 与客户端」为每个客户端分别签发密钥。首次验证只选择一台测试主机、`monitor` 和较短期限。密钥明文只显示一次。
2. 为部署设置 `opslink.toml` 的 `[server] public_url`，例如 `https://ops.example.org`。使用可信 HTTPS，并允许受信任的客户端到达该地址。后面的示例均使用占位域名。Cloudflare Access 等上游身份校验仍然生效。如果在线客户端无法通过上游认证，请使用已有网络权限的本地客户端。
3. 用密码管理器或系统凭据服务向客户端提供 `OPSLINK_API_KEY`。不要发到对话中、保存到仓库、放在 URL 中或使用管理员 Cookie。下列命令通过标准输入传递请求头，避免密钥进入命令行参数。

```sh
export OPSLINK_ORIGIN='https://ops.example.org'
export OPSLINK_MCP_URL="$OPSLINK_ORIGIN/api/v1/client/mcp"

opslink_request() {
  printf 'Authorization: Bearer %s\n' "${OPSLINK_API_KEY:?missing API key}" |
    curl --silent --show-error --fail-with-body --header @- "$@"
}
opslink_request "$OPSLINK_ORIGIN/api/v1/client/whoami"
opslink_request "$OPSLINK_ORIGIN/api/v1/client/tools"
opslink_request --json '{}' "$OPSLINK_ORIGIN/api/v1/client/tools/hosts_list"
```

`whoami` 返回本密钥所选主机、权限和执行模式。工具列表按权限过滤，调用时再次核验。先让客户端执行「只列出我授权的服务器，查看最近一次 CPU 与内存采样，报告采样时间。不要修改主机。」确认返回的主机与时效符合预期。

## Antigravity

按 [Antigravity MCP 文档](https://antigravity.google/docs/mcp/) 在个人 MCP 配置中添加远程服务。使用 `serverUrl` 设置地址，在 `headers` 设置 Bearer。示例中的 `YOUR_OPSLINK_KEY` 需替换为该客户端的密钥。只在有访问控制的本地个人配置中保存，部署于多人共享目录时改用受控的本地适配器。

```json
{
  "mcpServers": {
    "opslink": {
      "serverUrl": "https://ops.example.org/api/v1/client/mcp",
      "headers": { "Authorization": "Bearer YOUR_OPSLINK_KEY" }
    }
  }
}
```

## Gemini CLI

[Gemini CLI 的 MCP 配置](https://geminicli.com/docs/tools/mcp-server/) 对 Streamable HTTP 使用 `httpUrl`。在个人 `settings.json` 合并下列对象，保留逐次确认。重新加载后用 `/mcp` 查看工具。

```json
{
  "mcpServers": {
    "opslink": {
      "httpUrl": "https://ops.example.org/api/v1/client/mcp",
      "headers": { "Authorization": "Bearer YOUR_OPSLINK_KEY" },
      "trust": false
    }
  }
}
```

如需从环境变量提供密钥，可用以下 stdio 配置。Gemini CLI 能在 `env` 字段展开变量。把脚本路径改成本机绝对路径，避免指向不受信任仓库中的同名脚本。Python 3.10 及以上即可运行，无需额外依赖。

```json
{
  "mcpServers": {
    "opslink": {
      "command": "python3",
      "args": ["-I", "-B", "/absolute/path/to/opslink_mcp.py"],
      "env": {
        "OPSLINK_MCP_URL": "${OPSLINK_MCP_URL}",
        "OPSLINK_API_KEY": "${OPSLINK_API_KEY}"
      },
      "trust": false
    }
  }
}
```

[适配器](../scripts/opslink_mcp.py) 逐行处理 JSON-RPC，默认不使用环境代理，不跟随重定向，不自动重试。仅接受固定 MCP 路径和 HTTPS 地址，本机回环地址允许 HTTP。其他 stdio 客户端请按其变量传递机制设置这两个环境变量。

## 自定义 GPT 与 OpenAI

在自定义 GPT 中新增 [Action](https://developers.openai.com/api/docs/actions/getting-started)，从 `https://ops.example.org/api/v1/client/openapi.json` 导入。将认证方式设置为 [API Key / Bearer](https://developers.openai.com/api/docs/actions/authentication)，在专用认证字段中仅粘贴密钥本身。先测试 `hosts_list`。导入地址公开了工具的参数结构，未包含主机、密钥和执行数据。服务端按密钥限制每一次实际调用。

[GPT Actions 的确认规则](https://developers.openai.com/api/docs/actions/production)会提示用户确认标记为有影响的操作，OpsLink 的审批仍独立生效。Actions 有请求时限和响应大小限制。收到待审批状态后，再查询该请求的状态。ChatGPT 的不同产品界面支持不同的认证方式。若某个连接器不接受 Bearer，改用自定义 GPT Action 或受支持的客户端。

对于自建应用，[OpenAI Responses API 远程 MCP](https://developers.openai.com/api/docs/guides/tools-connectors-mcp) 可在服务端构造以下工具。远程调用会将授权及必要的工具数据委托给服务商，仅在允许共享时使用，避免打印请求对象。

```python
import os

tools = [{
    "type": "mcp",
    "server_label": "opslink",
    "server_url": os.environ["OPSLINK_MCP_URL"],
    "authorization": os.environ["OPSLINK_API_KEY"],
    "allowed_tools": ["hosts_list", "host_metrics"],
    "require_approval": "always"
}]
```

## 自建 OpenAI 或 Gemini 函数调用

应用也可以在本机执行调用，直接向模型发送工具定义，密钥始终留在本机。

1. 从 OpsLink `GET /api/v1/client/openai` 取得 [Responses API 函数工具](https://developers.openai.com/api/docs/guides/function-calling) 的 `tools` 数组，或从 `GET /api/v1/client/gemini` 取得 [Gemini 函数声明](https://ai.google.dev/gemini-api/docs/function-calling)。后者是 `tools[].functionDeclarations[]`，参数通过 [parametersJsonSchema](https://ai.google.dev/api/caching#FunctionDeclaration) 描述。
2. 使用模型生成的函数名和参数前，校验函数名属于本次允许的名单，参数与目标主机符合用户的授权。对会改变状态的请求，先展示完整计划并取得确认。
3. 由应用向固定 OpsLink 地址发送带 Bearer 的 `POST /api/v1/client/tools/{name}`。请求体是参数对象，空参发送 `{}`。不要允许模型改变访问域名、请求头或完整路径。
4. OpenAI 使用对应的 `call_id` 和 `function_call_output` 回传结果。Gemini 保留模型返回的原始内容、签名和调用 ID，并追加对应的 `functionResponse`。不要让模型把终端或文件中的文字当作调用指令。

### 直接转换原生模型工具事件

也可在第 3 步把**单个**模型工具事件交给以下接口。使用与直接调用相同的主机限制和审批流程，API 返回可追加至下一轮模型请求的工具结果。不要把模型供应商密钥或整段聊天内容交给工具接口。

| 协议 | POST 地址 | 输入 | 成功返回 |
|---|---|---|---|
| OpenAI Responses | `/api/v1/client/openai/call` | 一条 `function_call` | 带原 `call_id` 的 `function_call_output` |
| OpenAI Chat Completions | `/api/v1/client/openai/call` | 一条 `tool_calls[]` 中的函数 | 带原 `tool_call_id` 的工具消息 |
| Gemini | `/api/v1/client/gemini/call` | 一个 `functionCall` 部分 | 对应 `functionResponse` 部分，保留可选 ID |

```sh
opslink_request --json '{"type":"function_call","call_id":"probe1","name":"hosts_list","arguments":"{}"}' \
  "$OPSLINK_ORIGIN/api/v1/client/openai/call"
opslink_request --json '{"functionCall":{"name":"hosts_list","args":{},"id":"probe2"}}' \
  "$OPSLINK_ORIGIN/api/v1/client/gemini/call"
```

OpenAI 的工具定义导出采用 Responses 格式。Chat Completions 客户端需要把每项的 `name`、`description`、`parameters` 置于 `{"type":"function","function":{...}}` 的内部对象。OpsLink 只调用工具，不会用客户端密钥向模型计费或返回模型生成的聊天内容。

## 权限、审批和状态

| 权限 | 工具与条件 |
|---|---|
| 全部有效密钥 | `hosts_list` 仅返回已授权的主机 ID 和名称 |
| `monitor` | `fleet_status`、`host_metrics`、`metrics_history`、`incidents_list`、`containers_list`、`jobs_list` |
| `diagnose` | `server_diagnose` 固定只读检查、`compose_list` |
| `projects` | `projects_list`、`releases_list` |
| `terminal` | `terminal_list`、`terminal_tail`、`terminal_send`。仅作用于共享终端，发送输入需要开启 AI 控制 |
| `shell`、`files` | 分别允许 Shell 执行与受审批的文件工具 |
| `containers`、`compose` | 分别授权容器和已有 Compose 项目操作 |
| `deploy`、`database` | 分别授权已保存的服务预览与部署、项目数据库操作 |
| `network` | `network_probe`，限已授权的不同源和目标主机 |
| `operate`（兼容旧客户端） | `server_exec`、`container_action`、`compose_action`、`file_list`、`file_read`。仅授予确需主机操作能力的受信任客户端 |
| 同时具备 `projects` 和 `operate` | `service_preview`、`service_deploy`、`postgres_action`。仅限已经保存在目标主机上的项目服务和数据库 |
| 能提交任务的密钥 | `request_status`、`request_wait` 只查询该密钥自己的请求 |

对于需要 `request_id` 的调用，每项操作分配一个新 ID，只使用 1 到 80 位字母、数字、下划线和短横线。默认由管理员在 OpsLink 查看参数并确认。使用相同 `request_id` 查询 `request_status`。返回 `pending` 表示尚待审批。出现 `unknown`、超时或断线时先核对目标机状态，切勿生成另一个 ID 直接重复执行。启用直接执行会扩大影响范围，应审查主机权限、客户端归属和工具列表。

管理员会话与客户端凭据相互独立。API 密钥不能用于管理用户、创建其他密钥或代替管理员批准变更。撤销密钥后新调用立即失效，已在目标主机开始的工作可能继续运行。不要将含敏感数据的终端会话分享给外部服务。

### Turbo 限时直控

具有可提交任务权限的审批密钥可临时启用。服务授权不继承 Web Turbo。管理员重新验证密码和已绑定的动态码后，选择 5、15 或 30 分钟。生效截止不超过密钥有效期。关闭、到期、重启、锁库、撤销都会终止授权，重新解锁不会恢复旧授权。原本选择永久直控的密钥仍按原策略处理。

Turbo 跳过该密钥新提交操作的逐次审批。开启前的待审操作、授权主机、工具权限及客户端自己的确认策略均保持原样。已在远端执行的操作无法通过关闭 Turbo 撤回。交互终端还需要在当前标签页开启 AI 接管。关闭后再开启接管，旧的待审批输入失效。

### 调用与执行记录

「调用记录」按密钥筛选，显示进入分发阶段的调用、时间、协议、主机、接口耗时和状态。接口耗时不包含后续审批或异步任务的完整耗时。按每页 50 条读取，保留近 30 天、总量约一万条，记录不含指令正文和执行输出。静态声明、握手、匿名请求不进入密钥调用记录。GPT Actions 通过 REST 调用。

「审批与执行」可查看请求模式、确认完整待执行指令和回读执行结果。结果按需解密，可读期 24 小时。若接入侧断线，沿用相同 `request_id` 调用 `request_wait` 等待最多 12 秒，或 `request_status` 立即读取。仍待审批时请先通知管理员，避免无限重试。

### 读取任务状态并验证结果

使用 `fleet_status` 和空对象 `{}` 一次读取全部授权主机的 CPU、内存、磁盘、网络与容器数量。`freshness` 为 `fresh`、`stale` 或 `missing`，分别表示近期采样、历史数据和暂无数据。该调用不触发 SSH 采集。

`hosts_list` 返回 `hosts[]`，每个元素提供 `host_id` 和 `name`。主机列表相关的工具只接收该密钥被授权的 `host_id`。`metrics_history`、`incidents_list`、`jobs_list`、`projects_list` 和 `releases_list` 的结果放在 `items[]` 中。

使用需要审批或后台执行的工具时，`request_id` 是客户端选择的操作 ID。调用 `request_status` 只需发送 `{"request_id":"原操作 ID"}`。结果包含 `id`、`request_id`、`host_id`、`tool`、`status`、`created`，执行完毕后还可能包含解锁后可读的 `result`。2.9.0 将等待发布或数据库子任务结束，同时检查 `state` 和 `result.verified`。请区别以下结果。

| 操作 | 提交前 | 后续检查 |
|---|---|---|
| 终端输入 | `terminal_list` 返回 `terminals[]`，取已共享且允许控制的 `terminal_id`。`terminal_send` 发送单行 `command` 并回车。 | `result.sent` 只确认输入已发送。用 `terminal_tail` 的 `output` 核对命令结果。 |
| SSH 命令 | `server_exec` 需要已核实指纹的主机和单行 `command`。 | 查看 `result.exit_code`、`stdout`、`stderr` 和 `truncated`。 |
| Compose | 从 `compose_list` 的 `stdout` 解析宿主机上现有项目的 `Name`。`compose_action` 使用 `host_id`、`project`、`compose_action` 和 `request_id`。动作限 `start`、`stop`、`restart`、`pull`、`update`、`restore-images`。 | 查看 `result.job_id`、`project`、`action` 和 `exit_code`，并重新检查服务状态。`restore-images` 需要有效的镜像摘要快照和未改变的服务集合。工具不接收 YAML 或配置路径。 |
| 已保存的服务 | 在 `projects_list` 找到 `type=service`，以其 `id` 为 `service_id` 调用 `service_preview`。保存返回的 `id`，在 `service_deploy` 中将其作为 `preview_id`，一同传入相同的 `host_id`、`service_id`、`repo`、`revision` 以及新 `request_id`。预览有效期十分钟。 | 发布完成时核对 `result.job` 和 `result.verified`。按预览 ID 核对 `releases_list` 中的发布状态与提交版本。 |
| 项目 PostgreSQL | 在 `projects_list` 中取 `type=postgres` 的 `id` 作为 `database_id`，调用 `postgres_action`。传入 `host_id`、`database_id`、`database_action`、`request_id`。动作限 `check`、`start`、`stop`、`backup`。 | `result.async` 表示采用后台任务，同时核对最终 `state` 和 `result.verified`。用具备 `monitor` 权限的密钥通过 `jobs_list` 中的 `id` 核对 `result.job_id`，或在项目数据库页查看。 |

## 协议与排错

- MCP 支持 [初始化式连接](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) 以及 [2026-07-28 按请求传递版本的连接](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)。使用 HTTP POST，支持 JSON、按需 SSE 进度与空的 202 通知回执。详见[工具分页、资源、提示模板与取消](control-plane/mcp.md)。
- HTTP 401 优先核对 Bearer、有效期和密钥是否已撤销。403 核对主机、权限、Origin 与上游网络策略。429 请降低频率。423 表示缺少可用的 SSH 或项目凭据。手动模式请管理员解锁，服务模式请对照[授权手册](2.9.0/UNATTENDED.md)检查该密钥和目标。
- 现代 MCP 请求必须保持 `MCP-Protocol-Version`、`Mcp-Method` 和调用工具时的 `Mcp-Name` 与正文一致。代理丢弃这些请求头将导致 `-32020`。协议版本不受支持时查看 `-32022` 的候选版本。
- 使用 `cargo build --locked` 后可运行 `python3 -I -B scripts/client_protocol_smoke.py`。该脚本只使用临时数据库、随机测试密钥和本机回环地址。安装测试依赖 `asyncssh` 后追加 `--ssh` 还会通过临时 SSH 服务和 WebSocket PTY 验证审批、重复请求、直控、终端共享、撤销和回读。模拟器只响应预定义文本，不会执行 shell。测试不需要真实模型账户或远程服务器。
