# DNS 双栈故障判断与恢复建议

此模块只给出复核建议。没有云端写入、自动切流、主动拨测或 DNS 变更审批执行器。不能把建议视为授权。删除策略只移除本地判断状态。真实切换必须单独授权、复核权威记录、评估 TTL 与业务影响，并在切换后验证解析和服务。

## 建立策略

仅平台管理员兼工作空间 Owner 可查看自己的策略。创建和删除还需解锁保险库。需同时具有 `policy.manage`、`inventory.read`、`cloud.read` 和 `monitor.read`。限制在单一工作空间内，每个策略的资源均属于同一资源组。

1. 通过[云连接器](CLOUD.md)同步同一账户、同一域名下唯一的一对直连 A 和 AAAA 记录。快照需在 15 分钟内。多地址、代理记录、不一致地址、同步失败或账号停用时暂停判断。
2. 在 OpsLink 预先登记主、备、独立见证主机，校验三台机器的 SSH 身份。在拓扑中为两个 DNS 资源分别建立一条已确认的 `resolves_to` 或 `routes_to`，均指向当前实际服务主机。禁止依赖推断。建议补齐涉及的网关、数据库、代理等依赖，未录入的外部共享组件无法识别。
3. 使用管理员本人的专用客户端密钥 ID。该密钥需拥有 `network`、`network_probe` 和 `https` 的授权，静态目标同时包含三台主机。每把密钥只能绑定到一个策略。密钥 ID 不含令牌。每个工作空间最多 64 项。
4. 在 `/api/v1/workspaces/{id}/failover` 以 POST 添加策略。下列示例使用文档保留地址。DNS 和主备、见证均填写工作空间资源 ID。IPv4 与 IPv6 值应为各主机既有的预期地址。

```json
{
  "dns4": "RESOURCE_A",
  "dns6": "RESOURCE_AAAA",
  "primary": "PRIMARY_RESOURCE",
  "backup": "BACKUP_RESOURCE",
  "witness": "WITNESS_RESOURCE",
  "key_id": "CLIENT_KEY_ID",
  "primary_v4": "192.0.2.10",
  "primary_v6": "2001:db8::1",
  "backup_v4": "192.0.2.20",
  "backup_v6": "2001:db8::2",
  "threshold": 3,
  "recovery_threshold": 4,
  "cooldown_secs": 600
}
```

GET 同一路径查询当前状态。DELETE `/api/v1/workspaces/{id}/failover/{policy}` 取消策略。地址、SSH 主机身份、密钥代次或授权发生变化后，应重新检查范围并移除旧策略再建立新策略。[接口结构](../../src/api/workspaces/failover.openapi.json)已并入工作空间 OpenAPI。

## 证据与判断

系统复用该密钥原本就获准执行的 `network_probe`。由见证主机分别访问主备两个已登记目标，各做 IPv4、IPv6 一次 HTTPS 443 检查。工具参数为 `host_id`、`target_id`、`probe=https`、`family=ipv4` 或 `ipv6`，使用的是实际主机 ID。系统不会按策略自动发起这些调用。业务域名和主机访问名可能不同，主机访问名必须能验证 TLS 证书。探测仅是单一见证点的观测，见证点受损或请求路径差异仍会影响结果。

每次只保留判定和本地时间，不保存原始返回内容或命令。探测结果通过客户端权限复查后才能进入策略。过渡期旧令牌不参与判断。地址必须精确匹配预设的单一记录。证书验证通过并返回 2xx 或 3xx 才计健康，已验证的 5xx、连接被拒或超时才计失败。缺少解析、证书错误、4xx、未知状态和不匹配的记录均阻断。见证主机监控样本和每项探测的时效最多 120 秒。

| 状态 | 含义与处理 |
|---|---|
| `awaiting_dual_stack`、`unverified_probe`、`stale_probes`、`conflicting_probes` | 缺少可信双栈证据，需重新形成完整观测 |
| `witness_stale`、`dns_stale_or_drift`、`authorization_or_identity_changed` | 检查见证机采集、DNS 快照、实际路由和授权 |
| `dependency_conflict` | 核对已确认链路、共享依赖、额外用户、环路、跨组依赖或缺失资源。依赖图超过 512 个分支节点或 4096 项路径关系时也会阻断 |
| `split_stack`、`backup_unhealthy` | 双栈状态不一致或备用机不健康时，禁止建议切流 |
| `debouncing`、`cooldown` | 连续 2 至 10 个完整轮次，每轮间隔至少 20 秒。建议发出后冷却 120 至 86400 秒。重复观测不重复发布同一建议 |
| `awaiting_review` | `review_failover` 要求主端双栈均失败且备端双栈均健康。外部已完成切流、重新同步 DNS 并确认两条拓扑关系后，双方双栈持续恢复才产生 `review_restore` |

查询会重新检查当前身份、授权、依赖和数据时效。证据过期即不再显示建议。没有新探测时不会推进计数。状态、冷却和审核建议持久化，建议生成时写入工作空间审计和事件。未提供手动上报探测结论的 API。

## 隔离验证

使用 `cargo test --locked --offline --lib api::workspaces::` 运行状态机和内存数据库测试。使用构建好的本地二进制运行 `python3 scripts/cloud30_smoke.py` 检查策略 HTTP 创建、冲突、缺少新鲜数据、读取与删除授权。均使用固定模拟响应或本地临时数据。尚未做真实生产链路、云写入、DNS 缓存传播及真实切换验收。
