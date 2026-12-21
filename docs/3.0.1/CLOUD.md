# 3.0.1 云资源变更

管理员先在工作空间添加云账户，选择“验证并同步”。只有完整同步成功后才能提交变更。凭证只从服务端解密，AI 使用工作空间 Bearer 和资源 ID。个人工具 Key 与工作空间 Bearer 分开管理。

| 服务 | 账户配置 | 可申请变更 |
|---|---|---|
| [Cloudflare](https://developers.cloudflare.com/api/dns/records/methods/list/) | Token，按需限定账户 ID。读取 Zone、DNS，写入需目标 Zone 的 DNS 编辑权限 | 活跃 Zone 新建 A、AAAA 或 CNAME，修改同名同类型记录或删除指定记录 |
| [Netcup CCP](https://www.netcup.com/en/helpcenter/documentation/domain/our-api) | 域名、客户号、API Key、API 密码 | DNS 清单只读 |
| [Netcup SCP](https://www.netcup.com/en/helpcenter/documentation/servercontrolpanel/api) | 接入类型 SCP，API 中 region 填 scp，credential.token 填短期 Access Token，expires 填实际到期 Unix 秒 | 启动、停止服务器，不能重启 |
| [阿里云 ECS](https://www.alibabacloud.com/help/en/ecs/developer-reference/api-ecs-2014-05-26-startinstance) | 地域和 AccessKey，STS 需要 Token 及到期时间 | 启动、停止、重启 ECS 实例 |
| [腾讯云 CVM](https://cloud.tencent.com/document/api/213/15742) | 地域和 SecretId、SecretKey，临时凭证需要 Token 及到期时间 | 启动、停止、重启 CVM 实例 |

## 申请与审批

1. 对同一资源组，在服务账户和密钥上单独授予 `cloud.read`、`inventory.read`、`plan.read`、`cloud.propose`。读取缓存不需要授权自动同步。单独授权 cloud.sync 也不能执行写操作。
2. 查阅 [工作空间契约](workspaces.openapi.json)。下列路径相对于 /api/v1/workspaces/{id}。GET /cloud 列举账户，GET /cloud/{account} 通过 next_cursor 分页读取清单。取 items[].id 作为唯一目标。Zone 对应 cloud_domain，记录对应 cloud_dns，实例对应 cloud_instance。
3. POST /plans 提交提案。相同请求重复提交返回原计划。更改参数后重复使用 request_id 会返回 409。示例中的保留地址和占位 ID 不可直接用于生产。

```json
{
  "request_id": "dns-test-001",
  "action": "cloud",
  "targets": ["local-zone-resource-id"],
  "config": {
    "operation": "dns_create",
    "name": "test.example.org",
    "type": "A",
    "content": "192.0.2.1",
    "ttl": 1,
    "proxied": false
  }
}
```

4. 修改时使用 dns_update，目标为记录 ID，保持名称和类型。删除时 config 仅传 operation 为 dns_delete。服务器仅传 operation 为 instance_start、instance_stop 或 instance_reboot，以及 acknowledge_charges 为 true。停止实例可能继续计费。处理前先确认服务中断和费用风险。
5. 在工作空间的计划页核对差异和依赖。每票需要网页用户独立审批，最后一票要求已解锁且同时具备平台管理员及工作空间 owner/admin 权限。审批 API 要求 confirm_external 为 true 和原始 version。变更前复核快照、权限、资源状态和可用的记录修改时间。服务商仍可能在复核之后被其他系统修改。
6. 轮询 GET /plans。等待 success 和 result.verified 为 true。发出写请求后若回读未确认，结果为 unknown，先到服务商核实再同步，禁止自动重发。重启操作必须观察到中间状态及恢复运行。云端写入无法通过本地配置回滚撤销。

云同步授权仅用于清单读取。写操作必须能访问已解锁的主保险库。到期凭证需由管理员轮转，SCP 不做自动续期。已使用本机临时库和隔离响应样本验证，未使用真实云账户联调。

