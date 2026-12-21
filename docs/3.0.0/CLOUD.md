# 3.0 多云账户与只读同步

## 开通范围

首次添加只验证配置和封装凭证。点击「验证并同步」才会调用选定区域的真实云 API。一个连接器绑定一个工作空间、一个项目下的资源组、一个服务商和一个查询范围。需要多个区域时分别添加。请先检查组内具有 `cloud.read` 的用户，账单和预算等账户级数据也会向该组开放。优先使用短时、最小只读权限，先从基础功能开始。

| 适配器 | 配置和基础权限 | 明确勾选后才读取 |
|---|---|---|
| Cloudflare | API Token。允许[列出区域](https://developers.cloudflare.com/api/zones/methods/list/)和[读取 DNS](https://developers.cloudflare.com/api/dns/records/methods/list/)。可用 32 位十六进制账户 ID 限定区域 | `r2` 需要账户 ID 和 [R2 存储桶清单](https://developers.cloudflare.com/api/r2/buckets/methods/list/)权限，只取默认管辖区的桶元数据 |
| Netcup | 传统 CCP 的客户编号、API Key 和 API 密码。每条连接器对应一个 DNS 区名，调用 [Legacy API](https://www.netcup.com/en/helpcenter/documentation/domain/our-api) 的 login、infoDnsRecords、logout | 暂不支持新版 [CloudDNS](https://www.netcup.com/en/helpcenter/documentation/domain/netcup-api) 和服务器控制面。若 CCP 无法限制为只读，请充分评估授权范围 |
| 阿里云 ECS | AccessKey ID、Secret、区域名，支持 STS Token。[ACS3 签名](https://www.alibabacloud.com/help/en/sdk/product-overview/v3-request-structure-and-signature)调用 [DescribeInstances](https://www.alibabacloud.com/help/en/ecs/developer-reference/api-ecs-2014-05-26-describeinstances)，提取实例及其关联 IP 和 VPC | `disks` 查询 [DescribeDisks](https://www.alibabacloud.com/help/en/ecs/developer-reference/api-ecs-2014-05-26-describedisks)，`quota` 通过 [DescribeAccountAttributes](https://www.alibabacloud.com/help/en/ecs/developer-reference/api-ecs-2014-05-26-describeaccountattributes) 读取区域安全组上限 |
| 腾讯云 CVM | 中国站 SecretId、SecretKey、地域，支持 STS Token。使用 [TC3 签名](https://cloud.tencent.com/document/api/213/30654)和 [DescribeInstances](https://cloud.tencent.com/document/api/213/15728) 读取实例、关联 IP 和 VPC | `disks` 读取 [CBS 磁盘](https://cloud.tencent.com/document/api/362/16315)，`balance` 读取[余额](https://cloud.tencent.com/document/api/555/20253)，`billing` 读取[本月费用](https://cloud.tencent.com/document/product/555/35761)，`budgets` 读取[预算](https://cloud.tencent.com/document/product/555/123659)元数据 |

磁盘容量合计为已分配 GiB，遇到未知值返回 null。腾讯云 `real_balance_fen` 用分，`real_total_cost` 保留官方十进制字符串。按北京时间查询本月账单，准备中返回 `billing_ready=false` 和 null 金额。预算隐藏联系人和备注。多地域连接器可能引用同一份账单，请勿相加。

同步只记录可确认字段。DNS 保留名称、记录类型及 A/AAAA 地址，绝不保存 TXT 正文。SSH 状态为 `pending_authorization` 的实例需要独立配置主机和验证身份。服务商未列明的功能、对象内容、跨区遍历、完整流量计费、云端创建删除、实例启停、写 DNS、付费和预算修改均未开放。验证结果只代表当前凭证能读取已请求资源，空清单无法证明未调用的子权限。未使用真实云凭证联调。

## 操作接口

路径前缀为 `/api/v1/workspaces/{id}/cloud`。请求和响应结构见 [OpenAPI 路径片段](../../src/api/workspaces/cloud/cloud.openapi.json)。请求体限制 12 KiB。时间统一用 Unix 秒。查询需要 `cloud.read`，资源变更订阅还需要 `inventory.read`。每个工作空间最多 128 个连接器。

- GET 返回受权范围内的账户和服务商能力。GET `/{account}` 分页读取缓存，最多 100 条，下一页传回 `cursor`。版本改变后需要从第一页重取。
- POST 创建本地连接。请求含 `name`、`group_id`、`provider`、`region`、`credential`、可选的 `extra` 与 `expires`。Cloudflare 填 `token`。Netcup 填 `customer`、`key`、`secret`。两家公有云填 `key`、`secret`，可另填 `token`，此时必须设定有效期。
- POST `/{account}` 提交当前 `version` 与 `action`。`sync` 拉取完整快照。`rename` 需新 `name`。`rotate` 需整套新 `credential`，未指定 `expires` 时沿用旧截止时间。到期后须提供未来时间。更换云方令牌时还应在服务商撤销旧凭证。
- `disable` 停用连接并清除授权。`enable` 只恢复手动使用。`remove` 删除本地连接、缓存和相关引用，保留审计。提交流程均不删除云端资源。
- `grant` 为明确授权的连接器创建服务密封副本。`revoke` 清除副本、定时器和运行租约。新凭证、过期、停用或被绑定的服务账户失去授权时同样撤销。手动操作需平台管理员已解锁会话和所在组 Owner 或 Admin 的 `cloud.manage` 权限。
- 仅传 `grant` 时，组内经授权的工作空间服务密钥可用 `cloud.sync` 发起同步。带主机限定的密钥不可访问云操作。设置定时同步时同时指定 `service_id` 与 `interval_secs`，仅该服务账户及其有权限的密钥可同步。服务需有目标组及 `cloud.sync` 权限。首次计划在指定周期后触发，最低 300 秒，最高 86400 秒。默认不创建定时器。

示例只使用本地标识占位，不含任何密钥。

```json
{"action":"grant","version":3,"service_id":"SERVICE_ID","interval_secs":1800}
```

## 隔离和恢复

服务密钥遵循专用配置文件的 `[unattended]`。部署端在数据目录外挂载独立 32 字节随机文件，模式 0400 或 0600。HKDF 使用云清单专属上下文，绑定连接器、工作空间、资源组、服务商、地域、附加能力、到期时间和可选的服务及周期。数据库仅放密文。更换服务根后由管理员重新授权。Web 改密只重封装原有保险库数据密钥。备份按主项目流程保护数据库和配置，服务根单独保管，禁止写入镜像或提交到仓库。

同步每页及发布前复核授权。停用时已发出的请求不能收回，晚到结果会丢弃。定时器每 15 秒筛选到期任务，无需保存 Bearer。每个账户只允许一个同步，每工作空间两个，全进程三个。单请求最多 9 秒、2 MiB，每轮最多 48 次尝试、65 秒、2500 项。固定 HTTPS 端点，禁止跳转和代理。遇到 429 或 5xx 且没有 Retry-After 时，幂等查询最多追加一次尝试，Netcup 会话调用不重试。轮间冷却最少 30 秒，连续失败指数退避至 1920 秒。云端会话退出属于尽力操作，超时或授权撤销可能需要等待服务端回收。

上游通过分页做全量读取，本地比较规范化字段，只增量写入差异。单页失败、重复标识、超过上限或权限改变都保留上次成功快照。完整读取后消失的记录标为 `missing`，保留标识和历史关联。重启遗留的租约最多 90 秒，超时后可重新同步。查看 `last_sync`、`status`、`next_sync` 和 `scheduled_at`，连接中断后先查询原状态。409 表示版本冲突，423 需重新解锁或重新授权，429 需等待，502 请检查区域和只读权限。审计不记录原始请求、云端错误正文和凭证。保留记录长期增长时需评估本地数据库容量。

## 适配器开发和验证

新增服务商时在 `providers.rs` 定义显式查询和输出白名单，在 `transport.rs` 固定目标、签名、限额和敏感头标记。禁止接受用户提供的请求 URL、请求头、方法、任意透传动作或云端返回的下一页 URL。同步失败不可拼接部分结果。资源键使用账户 ID、类型和上游标识，关联资源不得授予 SSH 权限。

执行 `cargo test --locked api::workspaces::cloud` 验证四家 RPC 固定样本、请求签名、权限、分页、到期及事务。运行 `python3 scripts/cloud30_smoke.py` 验证本地 API、密文、资源组隔离、定时授权、停用、重启及撤销。脚本使用随机凭证和临时数据库，不调用云 API。真实验收另需每家最低权限的授权测试账户，检查空清单、多页清单、权限撤销、区域和账单单位。不得用生产写权限代替。
