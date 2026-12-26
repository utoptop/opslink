# MCP 发现、进度与取消

`/mcp` 和兼容路径 `/api/v1/client/mcp` 都接受带 Bearer 的 JSON-RPC POST。客户端应发送 `Content-Type: application/json` 和 `Accept: application/json, text/event-stream`。初始化式连接采用 [MCP 2025-11-25 Streamable HTTP](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)，同时保留仓库既有的较早版本和 `server/discover` 按请求协商路径。未做厂商认证。

## 协商与权限

`initialize` 的响应头 `MCP-Protocol-Version` 与正文 `result.protocolVersion` 一致。服务器生成新的 `Mcp-Session-Id`，客户端后续请求应原样带回。会话 ID 只用于关联，不能替代每次请求的凭据。服务端每次从当前授权生成目录，调用继续经过共享的参数、资源、审批和审计流程。通过 `server/discover` 接入的已有客户端请保留版本、能力和方法头约定，并在 `tools/call` 及 `prompts/get` 中传入与名称一致的 `Mcp-Name`。

超出授权范围的 `host_id`、`target_id` 统一返回 `CLIENT_SCOPE`（REST 403，MCP 调用结果中为 403），防止根据返回码判断主机是否存在。已授权但消失的主机仍返回 404。此收紧也适用于 REST、OpenAI 和 Gemini 共享调用路径。

## 按需读取工具

`tools/list` 和 `resources/list` 默认最多返回 64 项。可选的 OpsLink 扩展参数列在 `capabilities.experimental` 中。首次请求可指定 1 到 64 的页长及工具名前缀，后续请求只需要回传 `result.nextCursor`。

```json
{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"opslink.dev/pageSize":2,"opslink.dev/toolPrefix":"github_"}}}
```

```json
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"<nextCursor>"}}
```

没有 `nextCursor` 即已读完。切换方法、改变筛选条件或授权后的目录结构变化会使旧游标失效，收到 `-32602` 时应从首页重新读取。游标不授予权限。未提供持久订阅或目录变更推送，授权变化后请重新发现。

`resources/list` 返回轻量工具索引。用 `resources/read` 取得单个可见工具的 JSON 描述、输入与输出 Schema 和审批提示。没有主机凭据或远端日志。隐藏与未知资源都返回 `-32002`。

```json
{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"opslink://tools/host_metrics"}}
```

`prompts/list` 返回可用的计划审查模板。`prompts/get` 仅接受当前目录中的工具名。模板引导模型识别目标、风险、审批与验证步骤。取得模板不会执行操作或授予审批。

```json
{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"opslink_review_tool","arguments":{"tool":"host_metrics"}}}
```

## 调用与进度

带 `params._meta.progressToken` 且接受 `text/event-stream` 的 `tools/call` 返回该次 POST 的 SSE 响应。两个 `notifications/progress` 分别表示接收请求和响应就绪，随后发送最终 JSON-RPC 结果并结束流。进度只反映本次 RPC，实际任务可能还在等待审批。查阅 `structuredContent` 中的状态再决定下一步。旧客户端不带令牌时保持 JSON 响应。GET 保持 405，无独立事件流或 Last-Event-ID 回放。串行 stdio 桥会移除进度令牌以维持单行响应。

```json
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"hosts_list","arguments":{},"_meta":{"progressToken":"list-5"}}}
```

从另一个 POST 发送取消通知，`requestId` 是原 JSON-RPC 的 `id`，需保留数字或字符串类型。

```json
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":5}}
```

通知返回空的 202。只有原凭据、授权代次、会话及请求标识全部匹配时，才会尝试取消本进程中仍在等待的受支持读取。原调用若已完成则忽略。取消成功时原调用返回 `REQUEST_CANCELLED`。可取消的读取包括主机清单、监控与事件、任务日志、网络探测、GitHub 仓库列表与详情、`request_status` 和 `request_wait`。取消等待或断开连接不会取消持久化操作。对仍在排队或待审批的操作使用 `POST /api/v1/client/requests/{request_id}/cancel`，并核实最终状态。对未知结果禁止自动重试写入。

## 外部 MCP 探测

管理员通过 `POST /api/v1/ai/mcp/servers/{id}/test` 发起只读探测。新建端点使用不带用户信息、查询串或片段的 URL，鉴权信息存入加密请求头。拒绝重定向、保留的路由头、损坏的加密头、无效 JSON-RPC 响应和重复工具名。探测支持协商后的 JSON 响应，保存会话头以翻页，返回 `protocol_version`。老式静态工具表可不返回版本。总计最多读取 16 页、256 个工具和 2 MiB 正文。每次探测有独立超时。仅支持 SSE 响应的上游还不能接入。

目录导入时核对命名空间归属。新工具默认禁用且要求审批，已消失或 Schema 改变的工具会停用。外部工具仍处于管理目录中，本次没有授予 AI 客户端直接调用上游的能力。

## 验证

```sh
cargo test --locked --test phase5_copilot_2_0 t4_budgets_concurrency_mcp_prompts_memory_compaction_and_branching
cargo test --locked --lib -- ai::gateway::mcp api::client_api::protocol cloud_service_account_instant_activation_error_codes_and_logs mcp_jsonrpc_strict_schema_and_rest_request_id_regression
```

这些测试覆盖目录分页、授权收窄后的旧游标、直接资源访问、模板权限、协商响应头、JSON 与 SSE、取消隔离、参数拒绝及错误脱敏。本地回环上游夹具用于检查版本协商、会话头与两页工具的注册约束。针对实际部署仍需逐个测试网络与身份策略。

## 浏览器来源与回环测试

浏览器同源请求可以带会话 Cookie。旧有 MCP 入口为无 Cookie、携带有效 Bearer 的客户端保留跨源 HTTP(S) Origin 兼容性。来源必须是可解析的规范 origin，不能是 null、附带路径或重复的值。跨站 Cookie、缺失凭据或无效令牌不能通过此路径授权。若组织限制来源域名，建议在反向代理另行设置允许列表。只在可信入口提供 TLS。

可在安装 asyncssh 和 psutil 后从仓库根目录运行 `python3 scripts/client_protocol_smoke.py --ssh`。脚本使用本地服务、临时密钥、回环 SSH 和 PTY，覆盖客户端 API、OpenAPI、OpenAI Responses / Chat Completions、Gemini、MCP 和 stdio。此检查不需要第三方 AI 账号。
