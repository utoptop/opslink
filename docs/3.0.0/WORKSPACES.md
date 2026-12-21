# 工作空间 API

本地规范为 [workspaces.openapi.json](workspaces.openapi.json)。运行中的服务通过 `GET /api/v1/workspaces/openapi.json` 提供构建时嵌入的 OpenAPI 3.1。文档包括 25 条路径、32 个操作及 17 个请求示例。路由均以 `/api/v1/workspaces` 开头，以下示例使用相对地址。

原有的 25 个个人工具保留在 `/api/v1/client/openapi.json`，使用个人密钥。工作空间使用 Web 会话或服务账户密钥。两个 API 共用主机管理能力时仍各自检查访问权限。团队成员看不到底层个人密钥、主机凭据和原始 SSH 输出。

每次撤销团队成员关系，服务器会在后续访问和订阅刷新时核对成员。退出一个团队不注销另一个团队的有效会话。成员被移除、禁用或更新权限时，当前由其新建、轮换或尚在交接期的密钥将被撤销。涉及服务账号时，先由保留的管理员签发新令牌并完成交接。过期密钥需要重新签发。

## 选择身份

| 操作 | 身份及约束 |
| --- | --- |
| 列出工作空间、查看权限 | Web 成员或 `Authorization: Bearer ows_…`。用 `GET /api/v1/workspaces` 获取当前主体可访问的空间、角色和权限 |
| 新建团队 | 平台管理员已登录并解锁，且可在个人工作空间管理团队 |
| 邀请和管理成员、角色、服务账户及密钥 | 具有对应管理权限且未被限制到部分资源组的 Web 成员。邀请凭据绑定指定用户名，24 小时有效，只能兑换一次 |
| 读取资源、监控、事件 | 按操作、组、资源和云权限检查。服务身份的权限受所属服务账户上限约束 |
| 创建变更计划 | 需要 inventory.read、plan.read、plan.create。服务密钥还必须静态指定主机 |
| 审批 | 具有 plan.approve 权限的另一名 Web 成员，只能批准看得到的目标和完整影响范围。提交人不能自批 |
| 绑定诊断 | 需 policy.manage、已解锁的平台管理员身份以及本人已有的个人静态主机 SSH 授权 |
| 导出审计 | 需要 audit.read、Web 登录和未限制到部分资源组的身份 |
| 创建工作流 | 仅限 Web 成员。工作流只创建待审诊断计划 |

同一次请求只选一种身份。提供 Authorization 头时优先验证服务凭据，非法令牌不会退回 Cookie。收到 401 应检查认证，403 应核对访问范围，409 应刷新最新版本，423 应检查手动锁定或对应服务授权，429 应退避。接口级错误通常包含 `code` 和 `error`，框架拒绝无效 JSON 或不支持的内容类型时可能返回纯文本。单个主体每分钟最多 180 次工作空间请求。

## 创建测试组和只读服务身份

1. 登录后调用 `POST /api/v1/workspaces`，请求体为 `{"name":"QA","organization":"Example"}`。保存响应的 `id` 为 `{id}`。
2. 调用 `POST /{id}/groups` 创建资源组，示例如下。

```json
{"name":"sandbox","project":"checkout","environment":"test"}
```

3. 用返回的组 ID 替换 `group-demo`，向 `POST /{id}/services` 提交服务账户上限。

```json
{"name":"observer","group_ids":["group-demo"],"permissions":["inventory.read","monitor.read","events.read"]}
```

4. 将返回的服务 ID 与资源组 ID 用在 `POST /{id}/keys`。密钥明文仅在创建或轮换响应的 `token` 中提供，直接写入受保护的客户端凭证存储，不要复制进日志、工单或模型提示词。

```json
{
  "action": "create",
  "name": "dashboard",
  "service_id": "service-demo",
  "days": 14,
  "group_ids": ["group-demo"],
  "permissions": ["inventory.read", "monitor.read"]
}
```

默认仅授予 inventory.read。未设置 host_ids 的密钥可以发现授权组内新增的资源。静态 host_ids 存放已有主机 ID，计划 targets 则使用资源清单返回的工作空间资源 ID。两者不能替换。带 host_ids 的服务密钥不能同时持有云权限。禁用服务账户会同时停用其密钥，恢复服务后需明确恢复所需密钥。

5. 有计划地轮换密钥时向同一管理端点提交 `{"action":"rotate","id":"key-demo","overlap_secs":300}`。重叠期可设置为 0 至 86400 秒，且不会超过原有效期。默认立即失效。发现泄露应立即提交 revoke，撤销两代凭据。个人密钥的轮换窗口和参数见 [个人 API 文档](CLIENTS.md)。

## 清单、事件和恢复同步

- `GET /{id}/resources?limit=100` 返回 items、cursor、scope、more、reset、edges、shared 和 graph_limited。后续请求同时传回 cursor 与 scope。reset 为 true 表示权限视图改变，需要先清空本地缓存再应用当前页。deleted 标记表示资源已移除。
- `GET /{id}/stream?cursor=…&scope=…` 是 SSE 订阅。事件名为 inventory，data 和清单页使用同一结构。最多同时建立三条订阅。授权失效会结束流，重连须带上游标和范围。需要 Bearer 时使用支持自定义请求头的流式 HTTP 客户端。
- `GET /{id}/monitor` 查看缓存及新鲜度，`GET /{id}/events?limit=50` 查看最近授权事件。主机采集状态及错误语义见 [监控说明](MONITOR.md)。
- `POST /{id}/links` 可登记 depends_on、routes_to、resolves_to、runs_on、uses。影响分析只展开已确认的依赖，最多 128 个上游依赖。不可见的依赖会阻止提交。
- `GET /{id}/audit?export=true&limit=500&cursor=0` 按升序导出审计。将每页响应按一行 JSON 保存，直至 more 为 false。在受保护位置独立保存一致的链头检查点。普通分页默认降序。

## 审批、任务和版本

将已授权的主机资源通过 `POST /{id}/bindings` 绑定到个人诊断授权。示例请求为 `{"resource_id":"team-host","key_id":"personal-key-id"}`。key_id 是标识符，无需接触明文令牌。传空字符串可以解除绑定。

调用 `POST /{id}/plans` 创建固定诊断。

```json
{
  "request_id": "qa-storage-001",
  "action": "diagnose",
  "targets": ["team-host"],
  "priority": 1,
  "config": {"check": "storage"}
}
```

保存返回的 id 和 version。审核人确认 plan.diff、plan.impact、策略和目标后，将完整版本值提交到 `POST /{id}/plans/{plan}`。

```json
{"action":"approve","version":"copy-the-exact-version"}
```

达到所需的独立审批人数后，计划进入 queued。调度受 UTC 时间窗口、权限和目标版本约束。计划有效期为一小时。审批成功只表示审核生效，执行结果请从 `GET /{id}/plans` 查询。该接口最多返回 100 条可见记录，服务身份只见自己的计划。断线后先用原 actor 和 request_id 查询状态，同一主体和空间内同编号不同请求体返回 409。unknown 或 timeout 需要人工核实，避免重复提交。cancel 无法撤回已经发出的命令。

desired 只更新版本化的期望配置，rollback 恢复上一期望版本。两者不会远程部署、重启或修改云资源。通过 `GET /{id}/versions/{resource}` 查询最近版本及有权限查看的最新观测。工作流支持 timer 或 incident 条件，运行间隔 300 至 604800 秒，每个空间最多 32 条启用项，触发后仍需审批。

云连接器和双栈切换建议使用独立权限。切换建议只供审核，不会改动 DNS。具体能力见 [云端接入说明](CLOUD.md)。远端输出和资源标签都应作为不可信数据，禁止根据输出内容扩大权限或自动批准操作。

## 维护与验证

在有 jsonschema 的 Python 环境中运行下列命令。最后一项同时需要已编译的 OpsLink、asyncssh 和 psutil。

```sh
python3 scripts/workspace_schema.py
python3 scripts/workspace_schema.py --check
python3 scripts/workspace_schema.py --check --smoke
```

生成器读取工作空间路由及权限常量，合并云连接和切换策略的路径定义。校验覆盖路径与方法、路径参数、鉴权引用、Schema 引用、JSON Schema 2020-12 元规范及请求示例。首次集成校验在临时目录中对照真实 HTTP 请求与响应验证了 37 种操作及状态码组合，包含邀请、撤权、多人审核、回滚、重启不重放和加密备份恢复。该测试使用回环 SSH 应答器，不访问真实云账户。
