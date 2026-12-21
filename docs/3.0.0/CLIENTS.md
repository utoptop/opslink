# 个人 API Key 和任务授权

## 适用范围

个人控制器保留已有的 `/api/v1/client/*` 接口。Bearer 使用 `Authorization: Bearer olk_…`。登录、退出、浏览器关闭、Web 会话过期与客户端认证分别生效。缓存监控不依赖保险库。SSH 仍需有效的手动解锁，或由部署者挂载外部服务密钥并由签发管理员按密钥和静态主机授权。终端仍需管理员开启共享和控制。

团队服务账户使用独立的工作空间路由及 `ows_` 身份。团队管理员、邀请凭据和服务账户均不能用工作空间身份管理个人密钥。历史个人密钥仍归原管理员，签发者失去管理身份时既有撤销规则仍生效。

## 管理端

下表的地址均以 `/api/v1` 为前缀。只有签发人可在已解锁的管理员会话中管理自己的密钥。除停用、撤销和立即结束重叠期外，创建及编辑策略、恢复使用和轮换还需要重新验证管理员密码及已启用的二次验证码。客户端 Bearer 本身无管理权限。

| 方法与路径 | 请求 | 响应与行为 |
| --- | --- | --- |
| `GET /clients` | 空 | `keys` 最多 100 条，`requests` 最近 80 条，时间为 Unix 秒。仅提供提示前缀 |
| `POST /clients` | `name`、`days`、`password`、可选 `otp` 及下表授权字段 | `id` 和一次性 `token` |
| `PATCH /clients/{id}` | 可部分更新名称、有效期或授权字段，也可传 `disabled` 或 `end_overlap:true` | `ok, id, version, previous_until` |
| `POST /clients/{id}/rotate` | `password`、可选 `otp, version, grace_seconds` | 与 PATCH 相同，额外一次性返回新 `token` |
| `DELETE /clients/{id}` | 空 | 永久撤销两把令牌，返回 `revoked:true` |
| `GET /clients/calls?key_id=…` | 可选 `before` 游标 | 调用渠道、工具、主机、任务编号、耗时和结果 |
| `GET /clients/{id}/unattended` | 空 | 查看静态主机当前授权及外部密钥是否可用 |
| `POST /clients/{id}/unattended` | `host_id`、`action` 取 grant、lock、unlock、rotate 或 revoke。启用时另需主机指纹与复验因子 | 仅针对该主机的 SSH 授权 |
| `POST /clients/{id}/turbo` | `minutes` 取 0、5、15 或 30。开启时需复验 | 临时直控到期时间。0 表示立即停止 |

PATCH 和轮换建议提交最近一次查询得到的 `version`。版本冲突返回 409，请刷新后重新确认。名称最多 100 UTF-8 字节。有效期 `days` 为 1 至 90 天，自变更之时开始。已过期或撤销的密钥不能恢复。

| 授权字段 | 约束与默认值 |
| --- | --- |
| `host_ids` | 静态主机 ID 数组，最多 256 个。需要 SSH、项目、终端和任何变更操作时必须明确指定 |
| `host_tags` | 精确匹配任一主机标签，仅扩展 hosts_list 及 monitor 范围。最多 32 个标签，每个 80 UTF-8 字节。匹配超过 2048 台主机时拒绝调用。仅使用标签时，只允许 monitor |
| `scopes` | 默认为 `["monitor"]`。可选 diagnose、network、projects、terminal、shell、files、containers、compose、deploy、database 及兼容旧接口的 operate |
| `tools` | 默认空数组，表示使用范围内的全部工具。非空时进一步取交集。例如只允许 terminal_list 与 terminal_tail 可禁用终端输入。授权任务工具后自动提供 request_status 和 request_wait |
| `actions` | 按工具列出的非空操作数组。未列出的工具继续按范围及工具授权判定，禁止越权工具及未知枚举 |
| `priority` | 0 普通后台、1 默认、2 优先。任务按提交时的密钥策略入队，调用者不能传参提权 |
| `direct` | 默认 false，变更需审批。启用需具有实际可提交任务的工具权限 |

可限制的操作枚举如下。

| 工具 | 参数 | 可选值 |
| --- | --- | --- |
| server_diagnose | check | overview, cpu, memory, storage, services, docker |
| container_action | action | start, stop, restart |
| compose_action | compose_action | start, stop, restart, pull, update, restore-images |
| postgres_action | database_action | check, start, stop, backup |
| network_probe | probe | ping, traceroute, mtr, dns, tcp, tls, http, https |

下例允许查看带有指定标签的监控，只有已明确列出的主机可申请重启容器。占位值在管理员界面输入，不要将真实密码写入脚本或聊天记录。

```json
{
  "name": "观测与重启申请",
  "days": 14,
  "password": "<管理员复验>",
  "host_ids": ["<已确认的主机 ID>"],
  "host_tags": ["staging"],
  "scopes": ["monitor", "containers"],
  "tools": ["hosts_list", "fleet_status", "container_action"],
  "actions": {"container_action": ["restart"]},
  "priority": 1,
  "direct": false
}
```

## 无中断轮换与紧急处置

1. 签发管理员提交 `grace_seconds` 为 1 至 3600 的轮换请求。重叠期以原有效期为上限，期间禁止同时调整授权、新开 Turbo 或扩大无人值守授权。重新轮换会立即结束更早的一代令牌。
2. 新旧令牌共享同一逻辑密钥、请求编号空间、速率限制、工具权限与既有 SSH 授权。用新令牌请求 `GET /client/whoami`，核对 `overlap_token=false`、`static_host_ids`、动态并集 `host_ids` 和 `actions`，再切换调用端。管理页面仅显示 `previous_hint` 和 `previous_until`。
3. 完成切换后 PATCH 提交 `{"end_overlap":true}` 可提前结束。旧令牌立即失去认证，旧令牌尚未执行的待审批与排队任务被取消，新令牌提交的任务保留。重复提交相同请求编号会返回原任务，不能靠更换令牌重复执行。
4. 怀疑泄露时立即停用或永久撤销。未传 `grace_seconds` 或设为 0 延续旧版立即轮换行为，允许同时调整授权。立即轮换、实际修改策略、禁用或恢复均使旧代任务、Turbo、部署预览及服务授权失效。仅改名保留这些授权。停用后重新启用会使原主令牌再次有效，已泄露时应永久撤销。
5. 已经发往远程的命令无法保证中止。先查询原请求，遇到未知结果须人工核对目标状态。服务重启后未执行的排队任务取消，已经开始的任务标为 unknown，不会自动重试。

## 客户端发现与调度

`GET /client/tools`、OpenAI、Gemini 及 MCP 发现响应共享工具与枚举过滤。公开的 `/client/openapi.json` 展示工具全集，执行时始终按当前授权复验。401 表示令牌无效、禁用、过期或已撤销，403 表示权限不足，423 表示当前凭证不可用，429 表示达到限额。工具输出应按不可信输入处理。

新建写任务另有每把密钥 16 条的限制。统计待批、运行中及最近 60 秒创建的任务，同一任务只计一次。已完成的任务在这 60 秒内仍占名额。达到上限后，新任务返回 429，可按原 request_id 查询已提交任务。相同编号和参数的重放仍受一般 API 限流和权限复核。

每把逻辑密钥每分钟最多 120 次 API 请求，每位签发者每分钟总计最多 720 次。对同一签发者、主机和工具的组合，网络探测每分钟最多 24 次，SSH、终端及部署等高开销调用每分钟最多 60 次。写任务同主机串行，每主机最多 8 个在处理或排队的任务，全局并行上限 4，待执行加运行中总数上限 64。同主机优先级相同按入队顺序执行，等待每满 15 秒获得一级优先权，排队上限 60 秒。任务的 `priority`、`queue_ms`、旧版 `status` 与细分 `state` 同时返回。优先级不能抢占已开始的任务。

## 数据与验证

v22 新增 `client_access`、`client_previous`、`client_admissions` 三张关联表。旧记录缺少这些行时延续原授权、令牌代次 0 和默认优先级。PG 记录存储按表自动跟踪变更，无需改写已有个人密钥行。旧程序无法识别新表承载的禁用及细分授权，回滚必须恢复升级前一致备份，核查回滚点后的撤权记录并重新撤权，确认后再开放客户端流量。

本地运行 `cargo test --locked --lib api::client_api` 与 `cargo test --locked --lib redactor`。构建调试版后，在装有 asyncssh 和 psutil 的 Python 3.10+ 环境运行 `python3 scripts/client30_smoke.py`。该脚本只使用临时数据库、外部测试密钥、回环 HTTP 和 SSH 应答器。
